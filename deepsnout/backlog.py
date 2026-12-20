"""Offline workload estimates. Only fixed labels and aggregate counts leave this module."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
import math
import re
import sqlite3

from sqlalchemy import create_engine, make_url, or_, select

from .db import Finding, Host, now
from .finding_quality import (
    MAX_VISIBLE_FAMILIES, MIN_FAMILY_FINDINGS, MIN_FAMILY_HOSTS, _candidate,
)
from .normalize import GUID

DAY = 86400
DAYS = 30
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
    reason = "eligible"
    if row.priority != "review" or row.state in ("investigating", "malicious"):
        reason = "protected_priority_or_state"
    elif row.detector != "DS-BEH-001":
        reason = "other_detector"
    elif (not key or key[2] not in CATEGORIES or key[3] in ("unknown", "-", "")
          or key[4] not in LOCATIONS[:-1] or not isinstance(flags, dict)
          or not flags or any(type(value) is not bool for value in flags.values())):
        reason = "incomplete_context"
    elif key[5]:
        reason = "command_flags"
    partial = bool(_mapping(evidence.get("reference")).get("historical_reference_incomplete"))
    if partial and reason == "eligible":
        reason = "partial_baseline"
    return Lead(row.host_id, row.created, row.first_seen, row.state, row.closed, key, name,
                parent_guid, _valid(SHA256, proc.get("sha256")), reason,
                peer.get("available") is True and type(support) is int and support > 0,
                partial)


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


def _same_binary(rows):
    # Binary identity survives renames. Keep scope, parent, category and location.
    for group in _partition(rows, lambda r: (r.family[:-1], r.sha) if r.sha else None):
        if len({r.name for r in group}) > 1:
            yield group


def _numeric(rows):
    for group in _partition(rows, lambda r: r.family):
        if _qualifies(group):
            yield group


def _estimate(rows, methods, start_day=None):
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
        counts = Counter(int(r.created // DAY) - start_day for r in rows if r not in saved)
        result.update(days_at_or_above_12=sum(n >= 12 for n in counts.values()),
                      peak_reviews=max(counts.values(), default=0))
    return result


def _scenarios(rows, start_day=None):
    # Whole-period family estimates are deliberately separate from daily projections.
    timed = {
        "unchanged": (),
        "same_parent_10m": (_siblings,),
        "exact_wave_2h": (_wave,),
        "repeated_sibling_sets_2h": (_workflow_wave,),
        "variable_temp_wave_2h": (_temp_wave,),
        "combined_timed": (_workflow_wave, _siblings, _wave, _temp_wave),
    }
    if start_day is None:
        timed.update(current_family_shape=(_numeric,),
                     variable_temp_names=(_adaptive,),
                     renamed_binary=(_same_binary,),
                     combined=(*timed["combined_timed"], _same_binary, _adaptive, _numeric))
    return {label: _estimate(rows, methods, start_day) for label, methods in timed.items()}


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


def _prior_decisions(rows):
    # Descriptive overlap only. No assumption that a decision is still valid.
    earliest = {}
    for r in rows:
        if r.state == "expected" and r.closed is not None and r.reason == "eligible":
            key = (r.family, r.name, r.sha)
            earliest[key] = min(earliest.get(key, r.closed), r.closed)
    return sum(r.reason == "eligible" and r.state in OPEN and
               earliest.get((r.family, r.name, r.sha), r.created) < r.created for r in rows)


def _report(rows, start_day):
    backlog = [r for r in rows if r.state in OPEN]
    recent = [r for r in rows if start_day <= r.created // DAY < start_day + DAYS]
    families, tail = _families(backlog)
    return {
        "report_version": 1,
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
        },
    }


def _read(conn, start_day):
    query = (select(Finding.host_id, Host.namespace, Finding.detector, Finding.priority,
                    Finding.state, Finding.closed, Finding.created, Finding.first_seen, Finding.evidence)
             .join(Host, Host.id == Finding.host_id)
             .where(Host.namespace != "demo",
                    or_(Finding.state.in_(OPEN),
                        (Finding.created >= start_day * DAY) &
                        (Finding.created < (start_day + DAYS) * DAY)))
             .limit(MAX_ROWS + 1))
    rows = []
    with conn.execution_options(yield_per=500).execute(query) as result:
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
    return _report(rows, start_day)
