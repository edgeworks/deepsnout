"""Read-only model evaluation over retained findings. Never imported by the live detector."""
from collections import Counter, defaultdict

from .backlog import DAY, _lead, _siblings

EVALUATION_DAYS = 7
REFERENCE_DAYS = 28


def _workflows(rows):
    """One observed sibling set per process instance and ten-minute event window."""
    for group in _siblings(rows):
        first = group[0]
        parent = (first.family[0], first.family[3])
        children = tuple(sorted({(r.sha, r.family[4]) for r in group}))
        if len(children) >= 2:
            yield group, parent, children


def _usable(r):
    return (r.sha and r.family and r.family[1] == "DS-BEH-001" and r.flags_known
            and not r.partial and r.family[3] not in ("unknown", "-", "")
            and r.family[4] != "unknown")


def evaluate(rows, end_day, identifiers=None):
    """Score seven completed arrival days. Learn only from earlier, available UTC days."""
    scores = Counter()
    samples = []
    daily = []
    for day in range(end_day - EVALUATION_DAYS, end_day):
        arrivals = [r for r in rows if r.created // DAY == day]
        promoted = 0
        # No usable reference for delayed, incomplete or malformed findings.
        targets = [r for r in arrivals if _usable(r) and r.event // DAY == day]
        scores["held_for_review"] += len(arrivals) - len(targets)
        if targets:
            history = [r for r in rows if _usable(r) and r.created // DAY < day
                       and day - REFERENCE_DAYS <= r.event // DAY < day]
            parents, locations, observed = defaultdict(set), defaultdict(set), defaultdict(set)
            for r in history:
                key = (r.family[0], r.sha)
                parents[key].add(r.family[3])
                locations[key].add(r.family[4])
                observed[key].add(r.event // DAY)
            known_sets = defaultdict(set)
            for group, parent, children in _workflows(history):
                known_sets[parent, children].add(group[0].event // DAY)
            repeated = {key for key, days in known_sets.items() if len(days) >= 2}
            recurring_parents = {parent for parent, _ in repeated}
            scores["recurring_workflow_reference_days"] += int(bool(repeated))
            workflow = {}
            for group, parent, children in _workflows(targets):
                if (parent, children) in repeated:
                    workflow.update(dict.fromkeys(group, "recurring_workflow"))
                elif parent in recurring_parents:
                    workflow.update(dict.fromkeys(group, "different_sibling_set"))
            for r in targets:
                scores["scored"] += 1
                key = (r.family[0], r.sha)
                signals = []
                if len(observed[key]) >= 2:
                    scores["established_binary"] += 1
                    scores["multiple_known_parents"] += int(len(parents[key]) > 1)
                    if r.family[3] not in parents[key]:
                        signals.append("new_parent")
                    if r.family[4] not in locations[key]:
                        signals.append("new_location")
                elif not observed[key]:
                    signals.append("new_binary")
                if r.family[5]:
                    signals.append("command_flags")
                if workflow.get(r) == "different_sibling_set":
                    signals.append("different_sibling_set")
                if workflow.get(r) == "recurring_workflow":
                    scores["recurring_workflow"] += 1
                scores.update(signals)
                # No negative credit for a familiar workflow. Count independent dimensions.
                promote = len(signals) >= 2
                outcome = "promoted" if promote else "discovery"
                scores[outcome] += 1
                if r.state in ("malicious", "investigating"):
                    scores[outcome + "_now_flagged"] += 1
                if promote:
                    promoted += 1
                    if identifiers and len(samples) < 25:
                        samples.append({"id": identifiers[r], "signals": signals})
        daily.append(promoted)
    labels = ("held_for_review", "scored", "established_binary", "multiple_known_parents",
              "recurring_workflow_reference_days", "recurring_workflow", "new_binary",
              "command_flags", "new_parent", "new_location", "different_sibling_set",
              "promoted", "discovery", "promoted_now_flagged", "discovery_now_flagged")
    counts = {k: scores[k] for k in labels}
    counts.update(complete_utc_days=EVALUATION_DAYS, peak_promotions=max(daily),
                  days_at_or_above_12=sum(n >= 12 for n in daily))
    return counts, samples


def snapshot(db, clock):
    from sqlalchemy import select
    from .backlog import MAX_ROWS, ScanLimit
    from .db import Finding, Host

    end = int(clock // DAY)
    query = (select(Finding.id, Finding.host_id, Host.namespace, Finding.detector,
                    Finding.priority, Finding.state, Finding.closed, Finding.created,
                    Finding.first_seen, Finding.evidence)
             .join(Host, Host.id == Finding.host_id)
             .where(Host.namespace != "demo", Finding.detector == "DS-BEH-001",
                    Finding.created >= (end-EVALUATION_DAYS-REFERENCE_DAYS)*DAY,
                    Finding.created < end*DAY)
             .order_by(Finding.created, Finding.id).limit(MAX_ROWS+1))
    identifiers = {}
    with db.execute(query.execution_options(yield_per=500)) as result:
        for row in result:
            if len(identifiers) == MAX_ROWS:
                raise ScanLimit
            identifiers[_lead(row)] = row.id
    counts, samples = evaluate(identifiers.keys(), end, identifiers)
    return dict(at=clock, status="complete", counts=counts, samples=samples)
