"""Read-only model evaluation over retained findings. Never imported by the live detector."""
from collections import Counter, defaultdict

from .backlog import DAY, DAYS, LOCATIONS, _siblings

EVALUATION_DAYS = DAYS
REFERENCE_DAYS = 28


def _workflows(rows):
    """One observed sibling set per process instance and ten-minute event window."""
    for group in _siblings(rows):
        first = group[0]
        parent = (first.family[0], first.family[3])
        children = tuple(sorted({(r.sha, r.family[4]) for r in group}))
        if len(children) >= 2:
            yield group, parent, children


# The first matching reason owns the exclusion, so totals reconcile.
REASONS = ("partial_baseline", "missing_shape", "missing_sha256", "unknown_parent",
           "unknown_location", "incomplete_flags", "future_event_day", "over_24h_late")


def _exclusion(r):
    if r.partial:
        return "partial_baseline"
    if not r.family:
        return "missing_shape"
    if not r.sha:
        return "missing_sha256"
    if r.family[3] in ("unknown", "-", ""):
        return "unknown_parent"
    if r.family[4] not in LOCATIONS[:-1]:
        return "unknown_location"
    if not r.flags_known:
        return "incomplete_flags"
    if r.event // DAY > r.created // DAY:
        return "future_event_day"
    if r.created - r.event > DAY:
        return "over_24h_late"
    return None


def _reference(history):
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
    return parents, locations, observed, repeated


def _workflow_signals(targets, repeated):
    # End-of-arrival-day evaluation. A later day's arrivals cannot revise a score.
    recurring_parents = {parent for parent, _ in repeated}
    workflow = {}
    for group, parent, children in _workflows(targets):
        if (parent, children) in repeated:
            workflow.update(dict.fromkeys(group, "recurring_workflow"))
        elif parent in recurring_parents:
            workflow.update(dict.fromkeys(group, "different_sibling_set"))
    return workflow


def evaluate(rows, end_day, identifiers=None):
    """Score completed arrival days against evidence available before each event day."""
    start = end_day - EVALUATION_DAYS
    scores, held, promoted = Counter(), Counter(), Counter()
    samples = []
    by_event = defaultdict(list)
    batches = defaultdict(lambda: defaultdict(list))
    for r in rows:
        day, event_day = int(r.created // DAY), int(r.event // DAY)
        if r.detector != "DS-BEH-001" or day >= end_day:
            continue
        reason = _exclusion(r)
        if not reason:
            by_event[event_day].append(r)
        if day < start:
            continue
        scores["arrivals"] += 1
        if day >= end_day - 7:
            scores["last_7d_arrivals"] += 1
            # Reproduce a33's gate independently, including its looser location check.
            old_scored = (r.sha and r.family and r.flags_known and not r.partial and
                          r.family[3] not in ("unknown", "-", "") and
                          r.family[4] != "unknown" and day == event_day)
            scores["last_7d_old_held"] += int(not old_scored)
            if reason:
                scores["last_7d_held"] += 1
                scores["last_7d_held_" + reason] += 1
            elif day != event_day:
                scores["last_7d_delayed_scored"] += 1
        if reason:
            held[day] += 1
            scores["held_" + reason] += 1
            scores["held_now_flagged"] += int(r.state in ("investigating", "malicious"))
        else:
            batches[event_day][day].append(r)
            scores["delayed_scored"] += int(day != event_day)

    workflow_days = set()
    for event_day in sorted(batches):
        # Event time and availability must both precede the start of the event day.
        history = [r for d in range(event_day-REFERENCE_DAYS, event_day)
                   for r in by_event.get(d, ()) if r.created < event_day * DAY]
        parents, locations, observed, repeated = _reference(history)
        for day, targets in batches[event_day].items():
            if repeated:
                workflow_days.add(day)
            workflow = _workflow_signals(targets, repeated)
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
                    promoted[day] += 1
                    if identifiers and len(samples) < 25:
                        samples.append({"id": identifiers[r], "signals": signals})
    scores["held_for_review"] = sum(held.values())
    scores["recurring_workflow_reference_days"] = len(workflow_days)
    scores["last_7d_scored"] = scores["last_7d_arrivals"] - scores["last_7d_held"]
    daily = [promoted[d] for d in range(start, end_day)]
    workload = [promoted[d] + held[d] for d in range(start, end_day)]
    labels = ("held_for_review", "scored", "established_binary", "multiple_known_parents",
              "recurring_workflow_reference_days", "recurring_workflow", "new_binary",
              "command_flags", "new_parent", "new_location", "different_sibling_set",
              "promoted", "discovery", "promoted_now_flagged", "discovery_now_flagged")
    labels += ("arrivals", "delayed_scored", "held_now_flagged", "last_7d_arrivals",
               "last_7d_old_held", "last_7d_held", "last_7d_delayed_scored", "last_7d_scored")
    counts = {k: scores[k] for k in labels}
    for reason in REASONS:
        for prefix in ("held_", "last_7d_held_"):
            counts[prefix + reason] = scores[prefix + reason]
    counts.update(complete_utc_days=EVALUATION_DAYS, peak_promotions=max(daily),
                  reviews_including_held=sum(workload), peak_including_held=max(workload),
                  days_at_or_above_12_including_held=sum(n >= 12 for n in workload),
                  days_at_or_above_12=sum(n >= 12 for n in daily))
    return counts, samples


def snapshot(db, clock):
    from .backlog import _read, review_counts

    end = int(clock // DAY)
    rows = _read(db, end - DAYS)
    reviews = review_counts(rows, end)
    identifiers = {r: r.finding_id for r in rows if not r.demo and r.detector == "DS-BEH-001"}
    counts, samples = evaluate(identifiers.keys(), end, identifiers)
    return dict(at=clock, status="complete", counts=counts, samples=samples,
                production_reviews=reviews)
