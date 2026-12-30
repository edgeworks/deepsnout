"""Shared signal evaluation and the independent completed-day comparison report."""
from collections import Counter, defaultdict
from heapq import nsmallest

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


def evaluate(rows, end_day, identifiers=None, *, outcomes=None, days=EVALUATION_DAYS):
    """Score the requested arrival days against evidence available before each event day."""
    start = end_day - days
    scores, held, promoted = Counter(), Counter(), Counter()
    samples = []
    by_event = defaultdict(list)
    batches = defaultdict(lambda: defaultdict(list))
    for r in rows:
        day, event_day = int(r.created // DAY), int(r.event // DAY)
        if r.demo or r.detector != "DS-BEH-001" or day >= end_day:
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
            if outcomes is not None:
                outcomes[r] = ("held", ())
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
                if outcomes is not None:
                    outcomes[r] = (outcome, tuple(signals))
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
    counts.update(complete_utc_days=days, peak_promotions=max(daily),
                  reviews_including_held=sum(workload), peak_including_held=max(workload),
                  days_at_or_above_12_including_held=sum(n >= 12 for n in workload),
                  days_at_or_above_12=sum(n >= 12 for n in daily))
    return counts, samples


SIGNALS = ("new_binary", "new_parent", "new_location", "command_flags", "different_sibling_set")
STREAMS = ("normal", "tail", "catchup", "late", "partial", "unknown")
METRICS = ("arrivals", "promoted", "held", "discovery", "auto_expected", "joined",
           "cards", "promoted_cards", "held_cards")


def _stream(r):
    # A temporary live tail can run alongside historical collection. Older
    # findings have no provenance: a delay alone cannot identify a catch-up poll.
    if r.collection_mode in ("catchup", "tail"):
        return r.collection_mode
    if r.created - r.event > DAY:
        return "late"
    if r.partial:
        return "partial"
    if r.collection_mode == "normal":
        return "normal"
    return "unknown"


def _totals(days):
    totals = {key: sum(day[key] for day in days) for key in METRICS}
    totals.update(days_with_arrivals=sum(day["arrivals"] > 0 for day in days),
                  days_at_or_above_12=sum(day["cards"] >= 12 for day in days),
                  peak_cards=max(day["cards"] for day in days))
    return totals


def workload(outcomes, end_day):
    """Reconstruct shadow card openings using retained arrival and closure times.

    Start with an empty shadow inbox. Discovery cannot anchor a review. Attribute
    each opening to its first member so stream and outcome counts add up.
    """
    days = [Counter() for _ in range(EVALUATION_DAYS)]
    streams = {s: [Counter() for _ in days] for s in STREAMS}
    ended = {}
    discovery = Counter()
    for r in sorted(outcomes, key=lambda row: (row.created, row.finding_id or "")):
        outcome, signals = outcomes[r]
        index = end_day - int(r.created // DAY) - 1
        daily = days[index]
        stream = streams[_stream(r)][index]
        for bucket in (daily, stream):
            bucket["arrivals"] += 1
            bucket[outcome] += 1
        if outcome == "discovery":
            discovery.update(signals or ("no_signal",))
            continue
        if outcome == "promoted":
            daily.update(signals)
        # Use exactly the production identity at arrival. Its fallback is the
        # individual finding ID (including flagged and partial findings).
        if r.auto_expected:
            metric = "auto_expected"
        else:
            key = r.arrival_card or r.finding_id or r
            previous = ended.get(key, float("-inf"))
            if previous <= r.created:
                metric = "cards"
                daily[outcome + "_cards"] += 1
                stream[outcome + "_cards"] += 1
            else:
                metric = "joined"
            ended[key] = max(previous, r.closed if r.closed is not None else float("inf"))
        daily[metric] += 1
        stream[metric] += 1

    timeline = {}
    for i, day in enumerate(days):
        timeline[f"days_ago_{i+1:02d}"] = {
            **{k: day[k] for k in METRICS},
            "promotion_signals": {s: day[s] for s in SIGNALS},
            "cards_by_stream": {s: streams[s][i]["cards"] for s in STREAMS},
        }
    return dict(total=_totals(days), by_stream={s: _totals(streams[s]) for s in STREAMS},
                daily=timeline, discovery_signals={s: discovery[s] for s in (*SIGNALS, "no_signal")})


def _discovery_samples(outcomes, end_day):
    """Stable, intentionally stratified local examples, never part of the export."""
    groups = defaultdict(list)
    for r, (outcome, signals) in outcomes.items():
        if outcome == "discovery" and r.finding_id:
            group = signals[0] if signals else "no_signal"
            if r.state in ("investigating", "malicious"):
                group = "flagged"
            groups[group].append(r)
    # Finding IDs are random UUIDs. Interleave strata to avoid swamping rare
    # cases with common signals or selecting only the oldest arrival day.
    selected = []
    for group in ("flagged", *SIGNALS, "no_signal"):
        rows = nsmallest(25, groups[group], key=lambda r: r.finding_id)
        selected.extend(enumerate(rows))
    return [dict(id=r.finding_id, signals=list(outcomes[r][1]), stream=_stream(r),
                 days_ago=end_day - int(r.created // DAY), state=r.state)
            for _, r in sorted(selected, key=lambda item: item[0])[:25]]


def report(rows, end_day, *, local=False):
    outcomes = {}
    identifiers = {r: r.finding_id for r in rows} if local else None
    counts, samples = evaluate(rows, end_day, identifiers, outcomes=outcomes)
    result = dict(counts=counts, workload=workload(outcomes, end_day))
    if local:
        result.update(samples=samples, discovery_samples=_discovery_samples(outcomes, end_day))
    return result


def snapshot(db, clock):
    from .backlog import _read, review_counts

    end = int(clock // DAY)
    from .promotion import endpoint_activity
    rows = _read(db, end - DAYS)
    return dict(at=clock, status="complete", active_endpoints=endpoint_activity(db, end),
                production_reviews=review_counts(rows, end),
                **report(rows, end, local=True))
