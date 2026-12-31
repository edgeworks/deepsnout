"""Live binary review. A shared digest groups evidence, never grants trust."""
import json
import re
from sqlalchemy import case, func, select

from .db import Audit, BinaryApproval, Finding, Host, audit, now, set_state, uid
from .normalize import command_features, digest

DAY = 86400
FLAGS = frozenset(command_features("", ""))
OPEN = ("new", "investigating", "malicious")
RECEIPT_PREFIX = "Binary review v1 "


def binary_scope(namespace, evidence):
    """Only complete, unflagged behavioral findings qualify for a shared review."""
    if not namespace or namespace == "demo" or not isinstance(evidence, dict):
        return None
    p, env, flags, ref = (evidence.get(k) for k in ("process", "environment", "flags", "reference"))
    if not all(isinstance(x, dict) for x in (p, env, flags, ref)):
        return None
    if flags.keys() != FLAGS or any(v is not False for v in flags.values()):
        return None
    if ref.get("confidence") != "established" or ref.get("historical_reference_incomplete"):
        return None
    sha, parent = p.get("sha256"), p.get("parent")
    if not isinstance(sha, str) or not re.fullmatch("[0-9a-fA-F]{64}", sha) or sha == "0"*64:
        return None
    if not isinstance(parent, str) or parent.strip().lower() in ("", "-", "unknown"):
        return None
    if p.get("location") not in ("windows", "program-files", "user-profile",
                                 "network-share", "temporary", "downloads", "other"):
        return None
    if env.get("category") not in ("rare_application", "rare_launch_relationship"):
        return None
    if not isinstance(p.get("app"), str) or p["app"].strip().lower() in ("", "-", "unknown"):
        return None
    return dict(namespace=namespace, sha256=sha.lower(), parent=parent.lower(),
                location=p["location"], category=env["category"])


def binary_key(namespace, evidence):
    scope = binary_scope(namespace, evidence)
    return digest("DS-BEH-001/binary-v1", scope) if scope else None


def review_identity(*, at_creation=False):
    """Single source of truth for inbox partitioning and read-only measurements."""
    grouped = ((Finding.priority == "review") & (Finding.detector == "DS-BEH-001")
               & Finding.binary_key.is_not(None))
    if not at_creation:
        grouped = grouped & (Finding.state == "new")
    return case((grouped, Finding.binary_key), else_=Finding.id)


def inbox_groups(db, query, page):
    """Partition before pagination. Protected rows always get their own card."""
    group = review_identity()
    promoted = Finding.evidence["triage"]["route"].as_string() == "promoted"
    grouped = query.with_only_columns(
        func.min(Finding.id).label("representative"), func.count().label("members"),
        func.count(func.distinct(Finding.host_id)).label("hosts"),
        func.max(Finding.last_seen).label("latest"),
        func.max(case((Finding.priority == "high", 1),
                      (Finding.state.in_(("investigating", "malicious")), 1),
                      else_=0)).label("urgent"),
        func.min(case((promoted, Finding.id))).label("promoted")
    ).group_by(group).subquery()
    total = db.scalar(select(func.count()).select_from(grouped))
    cards = db.execute(select(Finding, Host, grouped.c.members, grouped.c.hosts, grouped.c.latest)
        .join(Host, Host.id == Finding.host_id).join(grouped, func.coalesce(grouped.c.promoted, grouped.c.representative) == Finding.id)
        .order_by(grouped.c.urgent.desc(), grouped.c.promoted.is_not(None).desc(), grouped.c.latest.desc(), Finding.id)
        .offset((page-1)*30).limit(30)).all()
    return total, cards


def _open(key):
    return (select(Finding, Host.namespace).join(Host)
            .where(Finding.binary_key == key, Finding.state.in_(OPEN))
            .order_by(Finding.id))


def _token(key, rows):
    return digest(key, [
        (f.id, f.state, f.priority, f.occurrences, float(f.last_seen),
         f.evidence.get("triage") if isinstance(f, Finding) else f.triage)
        for f, _ in rows])


class ReviewChanged(ValueError):
    """The reviewed snapshot is no longer current. No decision was written."""


def review_page(db, key, page, *, include_retained=False):
    summary = db.execute(select(Finding.id, Finding.state, Finding.priority,
                               Finding.occurrences, Finding.last_seen, Finding.host_id,
                               Finding.evidence["triage"].label("triage"))
                         .where(Finding.binary_key == key, Finding.state.in_(OPEN))
                         .order_by(Finding.id)).all()
    if not summary and not include_retained:
        return None
    # Once Phase 2 has routed the last open member, keep the original
    # evidence reachable without offering an approval over closed rows.
    query = select(Finding, Host).join(Host).where(Finding.binary_key == key)
    if summary:
        query = query.where(Finding.state.in_(OPEN))
        total = len(summary)
    else:
        total = db.scalar(select(func.count()).where(Finding.binary_key == key))
    if (page - 1) * 75 >= total:
        page = 1
    members = db.execute(query.order_by(Finding.last_seen.desc(), Finding.id)
                         .offset((page-1)*75).limit(75)).all()
    if not members:
        return None
    first, host = members[0]
    scope = binary_scope(host.namespace, first.evidence)
    recent = db.execute(select(func.count(), func.count(func.distinct(Finding.host_id)),
                               func.min(Finding.first_seen))
                        .where(Finding.binary_key == key, Finding.created >= now()-28*DAY)).one()
    return dict(key=key, scope=scope, members=members, page=page,
                size=len(summary), total=total, hosts=len({f.host_id for f in summary}),
                recent=recent, token=_token(key, [(f, None) for f in summary]) if summary else None,
                blocked=any(f.state != "new" or f.priority != "review" for f in summary))


def next_review(db, previous):
    """First remaining multi-member binary card in inbox order, excluding blocked groups."""
    eligible = ((Finding.state == "new") & (Finding.priority == "review")
                & (Finding.detector == "DS-BEH-001"))
    return db.scalar(select(Finding.binary_key)
        .where(Finding.binary_key != previous, Finding.state.in_(OPEN),
               ~Finding.binary_key.in_(select(BinaryApproval.key).where(BinaryApproval.expires > now())))
        .group_by(Finding.binary_key)
        .having(func.count() > 1, func.sum(case((eligible, 0), else_=1)) == 0)
        .order_by(func.max(Finding.last_seen).desc(), func.min(Finding.id)).limit(1))


def lock_context(db, key, *, shared=False):
    """Serialize a decision with arrivals, even when there is no timed rule to lock.

    Shard writers share this lock. A web transaction changes only one context.
    PostgreSQL's two-integer advisory keys are independent of the worker locks.
    """
    if key and db.get_bind().dialect.name == "postgresql":
        lock = func.pg_advisory_xact_lock_shared if shared else func.pg_advisory_xact_lock
        db.execute(select(lock(174220636, int(digest(key)[:7], 16))))


def approve(db, key, token, actor, reason="", days=28, *, decision_id=None):
    reason = reason.strip()
    if len(reason) > 500 or days not in (0, 7, 14, 28):
        raise ValueError("Use at most 500 characters and select a supported duration.")
    lock_context(db, key)
    policy = db.get(BinaryApproval, key, with_for_update=True) if days else None
    rows = db.execute(_open(key).with_for_update(of=Finding)).all()
    if not rows or _token(key, rows) != token:
        raise ReviewChanged("Membership or evidence changed. Reload the review.")
    for f, namespace in rows:
        if (f.state != "new" or f.priority != "review" or f.detector != "DS-BEH-001"
                or binary_key(namespace, f.evidence) != key):
            raise ValueError("Protected or mismatched member. No decisions changed.")
    stamp = now()
    decision_id = decision_id or uid()
    scope = binary_scope(rows[0][1], rows[0][0].evidence)
    if days:
        if policy and policy.expires > stamp:
            raise ValueError("Revoke the active approval before replacing it.")
        if not policy:
            policy = BinaryApproval(key=key)
            db.add(policy)
        policy.scope = dict(scope, decision_id=decision_id)
        policy.owner, policy.reason = actor, reason
        policy.created, policy.expires = stamp, stamp + days*DAY
    for f, _ in rows:
        f.evidence = dict(f.evidence, binary_decision={"id": decision_id, "closed": stamp})
        f.state, f.closed, f.active_key = "expected", stamp, None
    # One immutable receipt, independent of whether a timed rule exists or survives.
    detail = dict(scope=scope, count=len(rows), days=days, reason=reason)
    db.add(Audit(id=decision_id, created=stamp, actor=actor, action="binary.approved",
                 target=key, detail=RECEIPT_PREFIX + json.dumps(detail, ensure_ascii=False)))
    set_state(db, "finding_quality_snapshot", None)
    return len(rows)


def revoke(db, key, actor, *, expected_created=None):
    lock_context(db, key)
    policy = db.get(BinaryApproval, key, with_for_update=True)
    if policy:
        if expected_created is not None and str(policy.created) != expected_created:
            raise ValueError("This approval changed. Reload the approvals page.")
        db.delete(policy)
        audit(db, actor, "binary.revoked", key)


def active_approval(db, key, stamp):
    if not key:
        return None
    policy = db.get(BinaryApproval, key)
    if not policy or not policy.created <= stamp < policy.expires:
        return None
    blocked = db.scalar(select(Finding.id).where(Finding.binary_key == key,
        Finding.state.in_(("investigating", "malicious"))).limit(1))
    return None if blocked else policy


def _receipts():
    # Older free-text audit entries lack reliable membership and cannot be undone.
    return select(Audit).where(Audit.action == "binary.approved",
                               Audit.detail.startswith(RECEIPT_PREFIX))


def history(db, page=1, *, decision_id=None):
    query = _receipts().order_by(Audit.created.desc(), Audit.id)
    if decision_id:
        query = query.where(Audit.id == decision_id)
    entries = db.scalars(query.offset((page-1)*25).limit(26)).all()
    undone = {a.target: a for a in db.scalars(select(Audit).where(
        Audit.action == "binary.undone", Audit.target.in_([a.id for a in entries])))}
    return [dict(id=a.id, actor=a.actor, created=a.created, undone=undone.get(a.id),
                 **json.loads(a.detail.removeprefix(RECEIPT_PREFIX))) for a in entries[:25]], len(entries) > 25


def detach(f):
    """Later analyst dispositions supersede the link to a reversible decision."""
    # Explicit analyst actions, including Undo, own the disposition from here on.
    if f.evidence.get("triage", {}).get("route") in ("pending", "discovery", "delayed"):
        f.evidence = dict(f.evidence, triage=dict(f.evidence["triage"], route="manual"))
    if "binary_decision" in f.evidence:
        f.evidence = {k: v for k, v in f.evidence.items() if k != "binary_decision"}


def undo(db, decision_id, actor):
    """Reverse only this decision, including untouched automatic matches."""
    entry = db.scalar(_receipts().where(Audit.id == decision_id).with_for_update())
    if not entry or db.scalar(select(Audit.id).where(
            Audit.action == "binary.undone", Audit.target == decision_id)):
        raise ValueError("This approval is unavailable or has already been undone.")
    key = entry.target
    lock_context(db, key)
    policy = db.get(BinaryApproval, key, with_for_update=True)
    if policy and policy.scope.get("decision_id") == decision_id:
        revoke(db, key, actor)
    rows = db.scalars(select(Finding).where(Finding.binary_key == key,
        Finding.state == "expected").order_by(Finding.id).with_for_update()).all()
    members = [f for f in rows if f.closed is not None and
               f.evidence.get("binary_decision") == {"id": decision_id, "closed": f.closed}]
    # A later arrival can have the very same active identity. Keep each row
    # independently reviewable, with only one receiving future occurrences.
    keys = {f.id: digest(f.host_id, f.detector, f.context) for f in members}
    active = set()
    values = list(set(keys.values()))
    for start in range(0, len(values), 500):
        active.update(db.scalars(select(Finding.active_key).where(
            Finding.active_key.in_(values[start:start+500]))))
    for f in sorted(members, key=lambda f: (f.created, f.id)):
        identity = keys[f.id]
        f.active_key = digest("reopened", f.id) if identity in active else identity
        active.add(identity)
        f.state, f.closed = "new", None
        detach(f)
    audit(db, actor, "binary.undone", decision_id, f"Reopened {len(members)} finding{'' if len(members) == 1 else 's'}")
    set_state(db, "finding_quality_snapshot", None)
    return len(members)
