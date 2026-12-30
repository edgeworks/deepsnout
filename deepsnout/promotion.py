"""Phase 2 routing. Analyst decisions and detector evidence take precedence."""
from collections import Counter
import logging

from sqlalchemy import func, select, text, update

from .backlog import DAY, MAX_ROWS, ScanLimit, _lead
from .db import Audit, Coverage, Finding, Host, State, audit, now, set_state, transaction
from .normalize import digest
from .promotion_shadow import REFERENCE_DAYS, _exclusion, evaluate

LOG = logging.getLogger(__name__)
CUTOVER = "legacy_review_archive_v1"
STATUS = "phase2_status"
ROUTE = Finding.evidence["triage"]["route"].as_string()
INTERVAL = 60


def archive_legacy(db, *, confirm=False):
    """Offline, single transaction. New code marks its own candidates at creation."""
    if confirm and db.get_bind().dialect.name == "postgresql":
        db.execute(text("LOCK TABLE findings IN SHARE ROW EXCLUSIVE MODE"))
    version = db.get(State, "schema_version")
    if not version or version.value != 5:
        raise ValueError("Archive requires schema 5")
    previous = db.get(State, CUTOVER)
    if previous:
        return {"status": "already_archived", "changed": 0, "previous": previous.value["count"]}
    criteria = (
        Finding.priority == "review", Finding.state == "new", Finding.closed.is_(None),
        Finding.detector.in_(("DS-BEH-001", "DS-EXEC-001", "DS-EXEC-002", "DS-NET-001")),
        Finding.host_id.in_(select(Host.id).where(Host.namespace != "demo")),
        ROUTE.is_(None),
        ~Finding.id.in_(select(Audit.target).where(Audit.action.like("finding.%"))),
    )
    count = db.scalar(select(func.count()).select_from(Finding).where(*criteria))
    if not confirm:
        return {"status": "preview", "eligible": count}
    stamp = now()
    changed = db.execute(update(Finding).where(*criteria).values(
        state="archived", closed=stamp, active_key=None)
        .execution_options(synchronize_session=False)).rowcount
    if changed != count:
        raise RuntimeError("Archive membership changed. Stop all application services and retry.")
    set_state(db, CUTOVER, {"count": changed, "at": stamp})
    set_state(db, "finding_quality_snapshot", None)
    set_state(db, "promotion_shadow", {})
    audit(db, "operator", "phase2.archive", "legacy", f"Archived {changed} unreviewed findings")
    return {"status": "archived", "changed": changed}


def _arrival_day(db, day):
    # At most one day of delayed evidence can score, so include one extra prior day.
    query = (select(Finding.id, Finding.host_id, Host.namespace, Finding.detector,
                    Finding.priority, Finding.state, Finding.closed, Finding.created,
                    Finding.first_seen, Finding.evidence)
             .join(Host).where(Finding.detector == "DS-BEH-001", Host.namespace != "demo",
                               Finding.created >= (day - REFERENCE_DAYS - 1) * DAY,
                               Finding.created < (day + 1) * DAY).limit(MAX_ROWS + 1))
    rows, targets = [], {}
    with db.execute(query.execution_options(yield_per=500)) as result:
        for row in result:
            if len(rows) >= MAX_ROWS:
                raise ScanLimit
            lead = _lead(row)
            rows.append(lead)
            if row.created >= day * DAY and row.priority == "review":
                route = row.evidence.get("triage", {}).get("route")
                if (row.state, route) in (("new", "pending"), ("discovery", "discovery")):
                    targets[lead] = route
    outcomes = {}
    evaluate(rows, day + 1, outcomes=outcomes, days=1)
    changes = {}
    for lead, previous in targets.items():
        route, signals = outcomes[lead]
        # A later sibling can add a signal on this arrival day. Never retract a card.
        if previous == "discovery" and route != "promoted":
            continue
        detail = {"route": route, "signals": list(signals)}
        if route == "held":
            detail["reason"] = _exclusion(lead)
            if lead.created - lead.event > DAY:
                detail["route"] = "delayed"
        changes[lead.finding_id] = previous, detail
    return changes


def route_pending(db, stamp):
    """Process one UTC arrival day. Do not hold finding locks during scoring."""
    oldest = db.scalar(select(func.min(Finding.created)).where(
        Finding.state == "new", Finding.priority == "review",
        Finding.detector == "DS-BEH-001", ROUTE == "pending"))
    if oldest is None:
        return {}
    changes = _arrival_day(db, int(oldest // DAY))
    counts = Counter()
    ids = sorted(changes)
    for start in range(0, len(ids), 400):
        query = (select(Finding).where(Finding.id.in_(ids[start:start+400]))
                 .order_by(Finding.id).with_for_update().execution_options(populate_existing=True))
        for f in db.scalars(query):
            previous, detail = changes[f.id]
            if (f.state != ("new" if previous == "pending" else "discovery")
                    or f.priority != "review" or f.evidence.get("triage", {}).get("route") != previous):
                continue
            route = detail["route"]
            if route in ("discovery", "delayed"):
                # Keep searchable evidence under ordinary closed-row retention. Repeated
                # contexts must be eligible for fresh evaluation, including live after late.
                f.state, f.active_key, f.closed = route, None, stamp
            elif previous == "discovery":
                # A newer arrival might already own this context's active key.
                f.state, f.closed, f.active_key = "new", None, digest("promoted", f.id)
            f.evidence = dict(f.evidence, triage=dict(detail, at=stamp))
            counts[route] += 1
        db.flush()
    return dict(counts)


def refresh_routing(engine, stamp):
    """Failures leave pending candidates visible and never abort analysis."""
    try:
        with transaction(engine) as db:
            counts = route_pending(db, stamp)
            set_state(db, STATUS, {"at": stamp, "status": "ok", "counts": counts})
        return
    except ScanLimit:
        status = "over_limit"
    except Exception as exc:
        status = "failed"
        LOG.error("Phase 2 routing failed (%s). Pending reviews remain visible.", type(exc).__name__)
    with transaction(engine) as db:
        set_state(db, STATUS, {"at": stamp, "status": status})


def endpoint_activity(db, end_day):
    """Distinct non-demo endpoints with Sysmon process creation coverage per UTC day."""
    active = dict(db.execute(select(Coverage.day, func.count(func.distinct(Coverage.host_id)))
        .join(Host).where(Host.namespace != "demo", Coverage.event_id == 1, Coverage.count > 0,
                          Coverage.day >= end_day - 30, Coverage.day < end_day)
        .group_by(Coverage.day)).all())
    return {f"days_ago_{i:02d}": active.get(end_day - i, 0) for i in range(1, 31)}
