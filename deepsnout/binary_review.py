"""Live binary review. A shared digest groups evidence, never grants trust."""
import re
from sqlalchemy import case, func, select

from .db import BinaryApproval, Finding, Host, audit, now, set_state
from .normalize import command_features, digest

DAY = 86400
FLAGS = frozenset(command_features("", ""))
OPEN = ("new", "investigating", "malicious")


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
    grouped = query.with_only_columns(
        func.min(Finding.id).label("representative"), func.count().label("members"),
        func.count(func.distinct(Finding.host_id)).label("hosts"),
        func.max(Finding.last_seen).label("latest"),
        func.max(case((Finding.priority == "high", 1), else_=0)).label("urgent")
    ).group_by(group).subquery()
    total = db.scalar(select(func.count()).select_from(grouped))
    cards = db.execute(select(Finding, Host, grouped.c.members, grouped.c.hosts, grouped.c.latest)
        .join(Host, Host.id == Finding.host_id).join(grouped, grouped.c.representative == Finding.id)
        .order_by(grouped.c.urgent.desc(), grouped.c.latest.desc(), Finding.id)
        .offset((page-1)*30).limit(30)).all()
    return total, cards


def _open(key):
    return (select(Finding, Host.namespace).join(Host)
            .where(Finding.binary_key == key, Finding.state.in_(OPEN))
            .order_by(Finding.id))


def _token(key, rows):
    return digest(key, [(f.id, f.state, f.priority, f.occurrences, float(f.last_seen)) for f, _ in rows])


def review_page(db, key, page):
    summary = db.execute(select(Finding.id, Finding.state, Finding.priority,
                               Finding.occurrences, Finding.last_seen, Finding.host_id)
                         .where(Finding.binary_key == key, Finding.state.in_(OPEN))
                         .order_by(Finding.id)).all()
    if not summary:
        return None
    members = db.execute(select(Finding, Host).join(Host)
        .where(Finding.binary_key == key, Finding.state.in_(OPEN))
        .order_by(Finding.last_seen.desc(), Finding.id).offset((page-1)*75).limit(75)).all()
    if not members:
        return None
    first, host = members[0]
    scope = binary_scope(host.namespace, first.evidence)
    recent = db.execute(select(func.count(), func.count(func.distinct(Finding.host_id)),
                               func.min(Finding.first_seen))
                        .where(Finding.binary_key == key, Finding.created >= now()-28*DAY)).one()
    return dict(key=key, scope=scope, members=members, page=page,
                size=len(summary), hosts=len({f.host_id for f in summary}),
                recent=recent, token=_token(key, [(f, None) for f in summary]),
                blocked=any(f.state != "new" or f.priority != "review" for f in summary))


def approve(db, key, token, actor, reason, days):
    reason = reason.strip()
    if not 10 <= len(reason) <= 500 or days not in (0, 7, 14, 28):
        raise ValueError("Provide a 10–500 character reason and a supported duration.")
    rows = db.execute(_open(key).with_for_update(of=Finding)).all()
    if not rows or _token(key, rows) != token:
        raise ValueError("Membership or evidence changed. Reload the review.")
    for f, namespace in rows:
        if (f.state != "new" or f.priority != "review" or f.detector != "DS-BEH-001"
                or binary_key(namespace, f.evidence) != key):
            raise ValueError("Protected or mismatched member. No decisions changed.")
    stamp = now()
    if days:
        policy = db.get(BinaryApproval, key, with_for_update=True)
        if policy and policy.expires > stamp:
            raise ValueError("Revoke the active approval before replacing it.")
        if not policy:
            policy = BinaryApproval(key=key)
            db.add(policy)
        policy.scope = binary_scope(rows[0][1], rows[0][0].evidence)
        policy.owner, policy.reason = actor, reason
        policy.created, policy.expires = stamp, stamp + days*DAY
    for f, _ in rows:
        f.state, f.closed, f.active_key = "expected", stamp, None
    audit(db, actor, "binary.approved", key, f"{len(rows)} reviewed, {days} days. {reason}")
    set_state(db, "finding_quality_snapshot", None)
    return len(rows)


def revoke(db, key, actor):
    policy = db.get(BinaryApproval, key, with_for_update=True)
    if policy:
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
