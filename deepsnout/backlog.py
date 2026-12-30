"""Offline workload estimates. Only fixed labels and aggregate counts leave this module."""
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
import math
import re
import sqlite3

from sqlalchemy import create_engine, make_url, or_, select

from .db import Finding, Host, now
from .binary_review import review_identity
from .finding_quality import (
    MAX_VISIBLE_FAMILIES, MIN_FAMILY_FINDINGS, MIN_FAMILY_HOSTS, _candidate,
)
from .normalize import GUID, command_features

DAY = 86400
DAYS = 30
LOOKBACKS = (7, 14, 28)
FLAG_KEYS = frozenset(command_features("", ""))
MAX_ROWS = 100_000
OPEN = ("new", "investigating", "malicious")
CATEGORIES = ("rare_application", "rare_launch_relationship")
LOCATIONS = ("temporary", "windows", "program-files", "user-profile",
             "downloads", "network-share", "other", "unknown")
# Preserve both the first two characters and the compound suffix.
TEMP_NAME = re.compile(r"([a-z]{2})[a-z0-9]{2,30}(\.tmp\.exe)")
SHA256 = re.compile(r"[a-f0-9]{64}")


class ScanLimit(Exception):
    """No partial reports."""


@dataclass(slots=True, eq=False)
class Lead:
    host: str
    created: float
    event: float
    state: str
    closed: float | None
    family: tuple | None
    name: str
    parent_guid: str
    sha: str
    reason: str
    peer_match: bool
    partial: bool
    detector: str
    auto_expected: bool
    arrival_eligible: bool
    flags_known: bool
    finding_id: str | None = None
    current_card: str | None = None
    arrival_card: str | None = None
    demo: bool = False
    collection_mode: str | None = None
    route: str | None = None


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _valid(pattern, value):
    if isinstance(value, str) and re.fullmatch(pattern, value.lower()):
        return value.lower()
    return ""


def _lead(row):
    if not math.isfinite(row.first_seen) or not math.isfinite(row.created):
        raise ValueError("Invalid finding time")
    # Use the same shape and scope as Finding quality, even for protected rows.
    candidate = _candidate(row, row)
    key, name = candidate or (None, "")
    evidence = _mapping(row.evidence)
    proc = _mapping(evidence.get("process"))
    peer = _mapping(_mapping(evidence.get("environment")).get("cohort_reference"))
    support = peer.get("peers_with_same_parent_and_location")
    parent_guid = _valid(GUID, proc.get("parent_guid"))
    if parent_guid == "00000000-0000-0000-0000-000000000000":
        parent_guid = ""
    flags = evidence.get("flags")
    flags_known = (isinstance(flags, dict) and flags.keys() == FLAG_KEYS
                   and all(type(value) is bool for value in flags.values()))
    reason = "eligible"
    if row.priority != "review":
        reason = "protected_priority_or_state"
    elif row.detector != "DS-BEH-001":
        reason = "other_detector"
    elif (not key or key[2] not in CATEGORIES or key[3] in ("unknown", "-", "")
          or key[4] not in LOCATIONS[:-1] or not flags_known):
        reason = "incomplete_context"
    elif key[5]:
        reason = "command_flags"
    partial = bool(_mapping(evidence.get("reference")).get("historical_reference_incomplete"))
    if partial and reason == "eligible":
        reason = "partial_baseline"
    # Current disposition is unavailable at creation. Keep it out of replay features.
    arrival_eligible = reason == "eligible"
    if row.state in ("investigating", "malicious"):
        reason = "protected_priority_or_state"
    sha = _valid(SHA256, proc.get("sha256"))
    if sha == "0" * 64:
        sha = ""
    return Lead(row.host_id, row.created, row.first_seen, row.state, row.closed, key, name,
                parent_guid, sha, reason,
                peer.get("available") is True and type(support) is int and support > 0,
                partial, row.detector, "binary_approval" in evidence, arrival_eligible, flags_known,
                getattr(row, "id", None), getattr(row, "current_card", None),
                getattr(row, "arrival_card", None), row.namespace == "demo",
                evidence.get("collection_mode"), _mapping(evidence.get("triage")).get("route"))


def _partition(rows, key):
    groups = defaultdict(list)
    for row in rows:
        signature = key(row)
        if signature is not None:
            groups[signature].append(row)
    return groups.values()


def _qualifies(group):
    return (len(group) >= MIN_FAMILY_FINDINGS
            and len({r.host for r in group}) >= MIN_FAMILY_HOSTS)


def _families(rows):
    # Count every group, including those missing from the GUI's top 30.
    sizes = []
    tail = [r for r in rows if r.family is None]
    singletons = 0
    for group in _partition(rows, lambda r: r.family):
        if _qualifies(group):
            sizes.append(len(group))
        else:
            tail.extend(group)
            singletons += int(len(group) == 1)
    sizes.sort(reverse=True)
    return {
        "qualifying_families": len(sizes),
        "in_visible_families": sum(sizes[:MAX_VISIBLE_FAMILIES]),
        "in_omitted_families": sum(sizes[MAX_VISIBLE_FAMILIES:]),
        "outside_all_families": len(tail),
        "singleton_shapes": singletons,
        "without_process_shape": sum(r.family is None for r in tail),
    }, tail


def _timed_groups(rows, key, seconds, min_hosts, min_names=1):
    """Bound full span from the first event. No transitive chaining across days."""
    for group in _partition(rows, key):
        group.sort(key=lambda r: r.event)
        hosts, names = Counter(), Counter()
        start = end = 0
        while start < len(group):
            while end < len(group) and group[end].event - group[start].event <= seconds:
                hosts[group[end].host] += 1
                names[group[end].name] += 1
                end += 1
            if end - start > 1 and len(hosts) >= min_hosts and len(names) >= min_names:
                yield group[start:end]
                hosts.clear()
                names.clear()
                start = end
            else:
                # An early isolated event must not consume a subsequent burst.
                for counts, value in ((hosts, group[start].host), (names, group[start].name)):
                    counts[value] -= 1
                    if counts[value] == 0:
                        del counts[value]
                start += 1


def _siblings(rows):
    # Only children from the same parent instance on the same endpoint.
    def key(r):
        if r.parent_guid:
            return r.family[0], r.host, r.family[3], r.parent_guid

    return _timed_groups(rows, key, 600, 1)


def _wave(rows):
    # Match exact names, separate known hashes and missing hashes.
    return _timed_groups(rows, lambda r: (r.family, r.name, r.sha), 7200, 5)


def _workflow_wave(rows):
    # Repeated sibling sets, using the first event of each parent instance.
    # Include multiplicity. A different child set must split the bundle.
    bundles = {}
    signatures = {}
    for group in _siblings(rows):
        first = group[0]
        bundles[first] = group
        signatures[first] = tuple(sorted((r.family, r.name, r.sha) for r in group))
    for wave in _timed_groups(bundles, signatures.get, 7200, 5):
        yield [r for first in wave for r in bundles[first]]


def _adaptive_key(r):
    match = TEMP_NAME.fullmatch(r.name) if r.family[4] == "temporary" else None
    if match:
        return r.family[:-1], match.groups()


def _adaptive(rows):
    for group in _partition(rows, _adaptive_key):
        if _qualifies(group) and len({r.name for r in group}) >= 5:
            yield group


def _temp_wave(rows):
    return _timed_groups(rows, _adaptive_key, 7200, 5, min_names=5)


def _binary_context(r):
    # Drop only filename shape. Retain namespace, detector, category, parent, location and flags.
    return (r.family[:-1], r.sha) if r.family and r.sha else None


def _same_binary(rows):
    for group in _partition(rows, _binary_context):
        if len({r.name for r in group}) > 1:
            yield group


def _numeric(rows):
    for group in _partition(rows, lambda r: r.family):
        if _qualifies(group):
            yield group


def _estimate(rows, methods, start_day=None, *, detail=False):
    """Disjoint accounting. Retain one review per group, plus every unmatched row."""
    remaining = [r for r in rows if r.reason == "eligible"]
    saved = set()
    groups = 0
    for method in methods:
        consumed = set()
        for members in method(remaining):
            groups += 1
            consumed.update(members)
            first = min(members, key=lambda r: r.created)
            saved.update(r for r in members if r is not first)
        remaining = [r for r in remaining if r not in consumed]
    result = {"groups": groups, "fewer_reviews": len(saved), "reviews": len(rows) - len(saved)}
    if start_day is not None:
        result.update(_daily(r for r in rows if r not in saved))
    if detail:
        # Group representatives remain reviews but are not unexplained singletons.
        result["unmatched_eligible"] = _profile(remaining)
        result["held_separate"] = sum(r.reason != "eligible" for r in rows)
        result["unmatched_binary_support"] = _support(remaining, rows)
    return result


def _daily(rows):
    counts = Counter(int(r.created // DAY) for r in rows)
    return {"days_at_or_above_12": sum(n >= 12 for n in counts.values()),
            "peak_reviews": max(counts.values(), default=0)}


def _support(unmatched, population):
    keys = Counter((r.family[0], r.sha) for r in population if r.family and r.sha)
    return {
        "without_sha256": sum(not r.sha for r in unmatched),
        "only_occurrence_in_scope": sum(bool(r.sha) and keys[r.family[0], r.sha] == 1
                                        for r in unmatched),
        "also_observed_in_scope": sum(bool(r.sha) and keys[r.family[0], r.sha] > 1
                                      for r in unmatched),
    }


def _scenarios(rows, start_day=None):
    # All scenarios here use hindsight, including those applied to recent arrivals.
    timed = (_workflow_wave, _siblings, _wave, _temp_wave)
    methods = {
        "unchanged": (),
        "same_parent_10m": (_siblings,),
        "exact_wave_2h": (_wave,),
        "repeated_sibling_sets_2h": (_workflow_wave,),
        "variable_temp_wave_2h": (_temp_wave,),
        "combined_timed": timed,
        "current_family_shape": (_numeric,),
        "variable_temp_names": (_adaptive,),
        "renamed_binary": (_same_binary,),
        "combined": (*timed, _same_binary, _adaptive, _numeric),
        "binary_first": (_same_binary, *timed, _adaptive, _numeric),
        "families_first": (_numeric, _adaptive, _same_binary, *timed),
    }
    return {label: _estimate(rows, order, start_day, detail=label == "binary_first")
            for label, order in methods.items()}


def _profile(rows):
    reasons = Counter(r.reason for r in rows)
    locations = Counter(r.family[4] for r in rows if r.family)
    categories = Counter(r.family[2] for r in rows if r.family)
    return {
        "findings": len(rows),
        "reasons": {k: reasons[k] for k in ("eligible", "protected_priority_or_state",
                    "other_detector", "incomplete_context", "command_flags", "partial_baseline")},
        "locations": {k: locations[k] for k in LOCATIONS},
        "categories": {k: categories[k] for k in CATEGORIES},
        "with_parent_guid": sum(bool(r.parent_guid) for r in rows),
        "with_sha256": sum(bool(r.sha) for r in rows),
        "with_observed_peer_match": sum(r.peer_match for r in rows),
        "with_partial_baseline": sum(r.partial for r in rows),
    }


def _binary_analysis(rows):
    eligible = [r for r in rows if r.reason == "eligible"]
    # Sort only aggregate tuples. Ties cannot reveal input order or stable identifiers.
    sizes = sorted(((len(g), len({r.host for r in g}), len({r.event // DAY for r in g}),
                     len({r.name for r in g}), sum(r.family[4] == "temporary" for r in g))
                    for g in _same_binary(eligible)), reverse=True)
    ranks = {f"rank_{i:02}": {"findings": n, "hosts": hosts, "event_days": days,
                              "distinct_names": names, "temporary_findings": temp}
             for i, (n, hosts, days, names, temp) in enumerate(sizes[:20], 1)}
    return {
        "renamed_groups": len(sizes),
        "renamed_findings": sum(s[0] for s in sizes),
        "temporary_renamed_findings": sum(s[4] for s in sizes),
        "largest_groups": ranks,
        "additional_groups": max(0, len(sizes) - len(ranks)),
        "context_variation": _variation(rows),
    }


def _variation(rows):
    # Include flagged/protected records so that grouping cannot hide variation.
    valid = [r for r in rows if r.family and r.sha]
    groups = _partition(valid, lambda r: (r.family[0], r.sha))
    repeated = [g for g in groups if len(g) > 1]
    result = {"scoped_hashes": len(groups), "repeated_scoped_hashes": len(repeated),
              "findings_with_repeated_hash": sum(map(len, repeated))}
    for label, value in (
        ("parent", lambda r: r.family[3] if r.family[3] not in ("unknown", "-", "") else None),
        ("location", lambda r: r.family[4] if r.family[4] in LOCATIONS[:-1] else None),
        ("command_flags", lambda r: r.family[5] if r.flags_known else None),
        ("name", lambda r: r.name),
    ):
        comparable = varied = affected = 0
        for group in repeated:
            known = [v for r in group if (v := value(r)) is not None]
            comparable += int(len(known) >= 2)
            if len(set(known)) > 1:
                varied += 1
                affected += len(known)
        result[label] = {"comparable_hashes": comparable, "varying_hashes": varied,
                         "findings_on_varying_hashes": affected}
    return result


def _prior_time(index, key, arrival):
    # Strictly earlier. Peers in the same timestamp batch cannot teach each other.
    times = index.get(key, ())
    pos = bisect_left(times, arrival)
    return times[pos - 1] if pos else None


def _simulate(recent, history, named_history, days):
    reviews = []
    renamed_only = investigating = malicious = 0
    for r in recent:
        key = _binary_context(r) if r.arrival_eligible else None
        prior = _prior_time(history, key, r.created) if key else None
        cutoff = r.created - days * DAY
        if prior is None or prior < cutoff:
            reviews.append(r)
            continue
        named = _prior_time(named_history, (key, r.name), r.created)
        renamed_only += int(named is None or named < cutoff)
        # Outcomes are scored after the match. They never drive the decision.
        investigating += int(r.state == "investigating")
        malicious += int(r.state == "malicious")
    return {"reviews": len(reviews), "fewer_reviews": len(recent) - len(reviews),
            "matches_requiring_name_change": renamed_only,
            "matched_now_investigating": investigating, "matched_now_malicious": malicious,
            **_daily(reviews)}


def _replay(rows, recent, start_day):
    # The only availability timestamps are finding creation and retained expected closure.
    # Occurrences, last_seen and grouping statistics must never train this simulation.
    start = start_day * DAY
    oldest = start - max(LOOKBACKS) * DAY
    end = start + DAYS * DAY
    warmup = [r for r in rows if oldest <= r.created < start]
    result = {"warmup_findings": len(warmup),
              "warmup_days_with_arrivals": len({r.created // DAY for r in warmup}),
              "eligible_at_arrival_with_sha256": sum(r.arrival_eligible and bool(r.sha)
                                                     for r in recent)}
    for mode in ("prior_observation", "prior_expected"):
        history, named = defaultdict(list), defaultdict(list)
        for r in rows:
            key = _binary_context(r)
            if not key or not r.arrival_eligible:
                continue
            when = r.created
            if mode == "prior_expected":
                if r.auto_expected or r.state != "expected" or r.closed is None or not r.created <= r.closed:
                    continue
                when = r.closed
            if oldest <= when < end:
                history[key].append(when)
                named[key, r.name].append(when)
        for index in (history, named):
            for times in index.values():
                times.sort()
        result[mode] = {f"days_{d}": _simulate(recent, history, named, d)
                        for d in LOOKBACKS}
    return result


def _prior_decisions(rows):
    # Descriptive overlap only. No assumption that a decision is still valid.
    earliest = {}
    for r in rows:
        if not r.auto_expected and r.state == "expected" and r.closed is not None and r.reason == "eligible":
            key = (r.family, r.name, r.sha)
            earliest[key] = min(earliest.get(key, r.closed), r.closed)
    return sum(r.reason == "eligible" and r.state in OPEN and
               earliest.get((r.family, r.name, r.sha), r.created) < r.created for r in rows)


def _report(rows, start_day):
    backlog = [r for r in rows if r.state in OPEN]
    recent = [r for r in rows if start_day <= r.created // DAY < start_day + DAYS]
    families, tail = _families(backlog)
    return {
        "report_version": 3,
        "open_binary_analysis": _binary_analysis(backlog),
        "open": _profile(backlog),
        "current_families": families,
        "open_scenarios": _scenarios(backlog),
        "outside_families": _profile(tail),
        "outside_scenarios": _scenarios(tail),
        "recent_intake": {
            "complete_utc_days": DAYS,
            "days_with_arrivals": len({r.created // DAY for r in recent}),
            "findings_including_closed": len(recent),
            "open_matching_earlier_expected": _prior_decisions(recent),
            "now_expected": sum(r.state == "expected" for r in recent),
            "scenarios": _scenarios(recent, start_day),
            "binary_analysis": _binary_analysis(recent),
            "replay": _replay(rows, recent, start_day),
        },
    }


def review_counts(rows, end_day):
    """Current cards are exact. Reconstruct new-card episodes from retained lifetimes."""
    current = [r for r in rows if r.state in OPEN]
    cards = Counter(r.current_card for r in current)
    daily = Counter()
    raw, automatic, joined, diverted = 0, 0, 0, 0
    start = (end_day - DAYS) * DAY
    ended = {}
    # Include pre-window cards still open when the observation window started.
    # A repeat only starts another review after the last member closed.
    for r in sorted(rows, key=lambda item: item.created):
        if r.demo or r.created >= end_day * DAY:
            continue
        in_window = r.created >= start
        raw += int(in_window)
        if r.route in ("discovery", "delayed"):
            diverted += int(in_window)
            continue
        if r.auto_expected:
            automatic += int(in_window)
            continue
        key = r.arrival_card
        previous_end = ended.get(key, -math.inf)
        if in_window:
            if previous_end <= r.created:
                daily[int(r.created // DAY)] += 1
            else:
                joined += 1
        closed = r.closed if r.closed is not None else math.inf
        ended[key] = max(previous_end, closed)
    series = {f"days_ago_{offset:02}": daily[end_day-offset] for offset in range(1, DAYS+1)}
    return {
        "inbox_open_reviews": len(cards),
        "inbox_open_findings": len(current),
        "inbox_grouped_cards": sum(n > 1 for n in cards.values()),
        "inbox_demo_findings": sum(r.demo for r in current),
        "reconstructed_30d": {
            "findings_created": raw, "auto_expected": automatic, "joined_open_card": joined,
            "routed_outside_inbox": diverted,
            "new_reviews": sum(series.values()), "peak_new_reviews": max(series.values()),
            "days_at_or_above_12": sum(n >= 12 for n in series.values()),
            "daily_new_reviews": series,
        },
    }


def _read(conn, start_day):
    # An arrival on day one may belong to the prior event day. Include its full history.
    history_start = (start_day - max(LOOKBACKS) - 1) * DAY
    end = (start_day + DAYS) * DAY
    retained = ((Finding.created >= history_start) & (Finding.created < end)) | (
        (Finding.closed >= start_day * DAY) & (Finding.created < end)) | (
        (Finding.state == "expected") & (Finding.closed >= history_start) & (Finding.closed < end))
    query = (select(Finding.id, Finding.host_id, Host.namespace, Finding.detector, Finding.priority,
                    Finding.state, Finding.closed, Finding.created, Finding.first_seen, Finding.evidence,
                    review_identity().label("current_card"),
                    review_identity(at_creation=True).label("arrival_card"))
             .join(Host, Host.id == Finding.host_id)
             .where(or_(Finding.state.in_(OPEN), (Host.namespace != "demo") & retained))
             .limit(MAX_ROWS + 1))
    rows = []
    with conn.execute(query.execution_options(yield_per=500)) as result:
        for row in result:
            if len(rows) == MAX_ROWS:
                raise ScanLimit
            rows.append(_lead(row))
    return rows


def analyze_backlog(config, clock=None):
    """Dedicated read-only connection. Never call normal initialization or migrations."""
    url = make_url(config.url())
    start_day = int((now() if clock is None else clock) // DAY) - DAYS
    if url.get_backend_name() == "sqlite":
        if not url.database or url.database == ":memory:" or url.database.startswith("file:"):
            raise ValueError("Existing SQLite database path required")
        uri = Path(url.database).resolve().as_uri() + "?mode=ro"
        engine = create_engine("sqlite://", creator=lambda: sqlite3.connect(uri, uri=True))
    elif url.get_backend_name() == "postgresql":
        engine = create_engine(url, hide_parameters=True)
    else:
        raise ValueError("Unsupported database")
    try:
        with engine.connect() as conn:
            if conn.dialect.name == "postgresql":
                conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            else:
                conn.exec_driver_sql("PRAGMA query_only=ON")
            rows = _read(conn, start_day)
    finally:
        engine.dispose()
    production = review_counts(rows, start_day + DAYS)
    rows = [r for r in rows if not r.demo]
    result = _report(rows, start_day)
    result["production_reviews"] = production
    from .promotion_shadow import report
    shadow = report(rows, start_day + DAYS)
    result["promotion_shadow"] = shadow["counts"]
    result["shadow_workload"] = shadow["workload"]
    return result
