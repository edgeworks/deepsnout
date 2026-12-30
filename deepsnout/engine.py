"""Deterministic findings from contextual novelty and behavioral change.

One analysis writer per host shard. Receipts and analysis cursors commit
with their observations. Baselines use completed prior UTC days.
"""
import ipaddress
import math
import statistics
from sqlalchemy import select, func, delete, update, tuple_
from . import receipt_capacity
from .receipt_capacity import CapacityError
from .db import (Host, Coverage, Seen, BatchReceipt, Process, BehaviorDay, Window,
                 Finding, Expectation, Job, Audit, LoginSession, State,
                 policy, now, set_state)
from .normalize import digest, VERSION
from .features import Diversity, service_group
from .peer_groups import peer_group_suppression_allowed
from .environment_novelty import environment_novelty, prime_fleet_counts
from .finding_quality import matching_family_expectation
from .binary_review import binary_key, active_approval, lock_context
from .db import BinaryApproval

DAY = 86400
WINDOW = 1800
ENGINE_VERSION = "behavior-v3"
SCRIPT_APPS = {"powershell.exe", "pwsh.exe", "mshta.exe", "regsvr32.exe", "cmd.exe",
               "cscript.exe", "wscript.exe", "rundll32.exe"}
USER_LOCATIONS = {"temporary", "downloads", "user-profile", "network-share"}
UNUSUAL_PARENTS = {"winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe",
                   "chrome.exe", "msedge.exe", "firefox.exe"}
EXPECTABLE = {"DS-EXEC-002", "DS-BEH-001"}


def host_key(namespace, host):
    return digest(namespace, host)[:32]


def execution_context(e):
    # A hash/version change alone is not a new behavior.
    return digest(e.app, e.parent, e.location, e.flags)


def _day_counts(db, pairs, day, cfg):
    """Match the scalar reference queries for the requested hosts and contexts."""
    hosts = {hid for hid, _ in pairs}
    since = day - cfg.baseline_days
    observed = dict(db.execute(select(Coverage.host_id, func.count(func.distinct(Coverage.day)))
        .where(Coverage.host_id.in_(hosts), Coverage.event_id == 1,
               Coverage.day >= since, Coverage.day < day).group_by(Coverage.host_id)).all())
    familiar = {(hid, ctx): n for hid, ctx, n in db.execute(
        select(BehaviorDay.host_id, BehaviorDay.context, func.count())
        .where(tuple_(BehaviorDay.host_id, BehaviorDay.context).in_(pairs),
               BehaviorDay.day >= since, BehaviorDay.day < day)
        .group_by(BehaviorDay.host_id, BehaviorDay.context))}
    current = dict(db.execute(select(BehaviorDay.host_id, func.count())
        .where(BehaviorDay.host_id.in_(hosts), BehaviorDay.day == day)
        .group_by(BehaviorDay.host_id)).all())
    return observed, familiar, current


def reference(db, host, context, app, ts, cfg, *, counts=None):
    day = int(ts) // DAY
    since = day - cfg.baseline_days
    if counts is None:
        observed = db.scalar(select(func.count(func.distinct(Coverage.day))).where(
            Coverage.host_id == host.id, Coverage.event_id == 1,
            Coverage.day >= since, Coverage.day < day)) or 0
        familiar = db.scalar(select(func.count()).select_from(BehaviorDay).where(
            BehaviorDay.host_id == host.id, BehaviorDay.context == context,
            BehaviorDay.day >= since, BehaviorDay.day < day)) or 0
    else:
        observed = counts[0].get(host.id, 0)
        familiar = counts[1].get((host.id, context), 0)
    eligible, seen = 0, 0
    suppressive = False
    if host.cohort != "unassigned":
        qualified = select(BehaviorDay.host_id).where(BehaviorDay.app == app,
            BehaviorDay.day >= since, BehaviorDay.day < day).group_by(BehaviorDay.host_id).having(
            func.count(func.distinct(BehaviorDay.day)) >= cfg.minimum_days)
        shared = [Host.id.in_(qualified), Host.namespace == host.namespace,
                  Host.cohort == host.cohort, Host.id != host.id,
                  BehaviorDay.day >= since, BehaviorDay.day < day, BehaviorDay.app == app]
        eligible = db.scalar(select(func.count(func.distinct(Host.id))).join(
            BehaviorDay, BehaviorDay.host_id == Host.id).where(*shared)) or 0
        seen = db.scalar(select(func.count(func.distinct(Host.id))).join(
            BehaviorDay, BehaviorDay.host_id == Host.id).where(
            *shared, BehaviorDay.context == context)) or 0
        suppressive = peer_group_suppression_allowed(db, host.cohort)
    return {"prior_observed_days": observed, "prior_context_days": familiar,
            "local_new": familiar == 0, "peer_seen": seen, "peer_eligible": eligible,
            "peer_evidence_available": eligible > 0,
            "peer_group_suppression_allowed": suppressive,
            "peer_qualified": suppressive and eligible >= cfg.minimum_peer_hosts,
            "cohort": host.cohort,
            "reference_days": cfg.baseline_days, "reference_before": day * DAY,
            "confidence": "established" if observed >= cfg.minimum_days else "learning"}


def _behavior_identity(original, evidence, priority):
    """Refine the old filename identity without rewriting historical decisions."""
    p = evidence.get("process", {})
    return digest(original, p.get("sha256"), p.get("parent"), p.get("location"),
                  evidence.get("flags"), priority,
                  bool(evidence.get("reference", {}).get("historical_reference_incomplete")))


def make_finding(db, host, detector, context, ts, title, summary, evidence, priority="review"):
    key = None
    original = context
    if detector == "DS-BEH-001":
        context = _behavior_identity(original, evidence, priority)
        if priority == "review":
            key = binary_key(host.namespace, evidence)
            lock_context(db, key, shared=True)
    active_key = digest(host.id, detector, context)
    legacy = digest(host.id, detector, original)
    matches = db.scalars(select(Finding).where(Finding.active_key.in_([active_key, legacy]))
                         .order_by(Finding.id).with_for_update()).all()
    for existing in matches:
        if existing.active_key != active_key and _behavior_identity(
                original, existing.evidence, existing.priority) != context:
            continue
        existing.last_seen = max(existing.last_seen, ts)
        existing.occurrences += 1
        return existing

    # Old filename expectations must not bless an unseen binary or changed context.
    if key and matching_family_expectation(db, host.namespace, detector, evidence):
        if db.scalar(select(Finding.id).where(
                Finding.binary_key == key, Finding.state == "expected").limit(1)):
            return None
    if detector in EXPECTABLE and priority != "high":
        contexts = db.scalars(select(Expectation.context).where(
            Expectation.host_id == host.id, Expectation.detector == detector,
            Expectation.context.in_([context, original]), Expectation.revoked.is_(False),
            Expectation.created <= now(), Expectation.expires > now())).all()
        if context in contexts:
            return None
        if original in contexts and key and db.scalar(select(Finding.id).where(
                Finding.host_id == host.id, Finding.context == original,
                Finding.binary_key == key, Finding.state == "expected").limit(1)):
            return None
    evidence = {**evidence, "normalizer": VERSION, "engine": ENGINE_VERSION,
                "interpretation": "Investigation lead, not a verdict of compromise"}
    stamp = now()
    approval = active_approval(db, key, stamp)
    if approval:
        # Retain the original finding and repeat count in Expected. Never train a new
        # analyst decision from an automatic match, or extend the approval's expiry.
        previous = db.scalar(select(Finding).where(
            Finding.host_id == host.id, Finding.context == context, Finding.binary_key == key,
            Finding.state == "expected", Finding.created >= approval.created)
            .order_by(Finding.created.desc()).limit(1).with_for_update())
        decision_id = approval.scope.get("decision_id")
        if (previous and previous.evidence.get("binary_approval") == approval.created
                and (not decision_id or previous.evidence.get("binary_decision") ==
                     {"id": decision_id, "closed": previous.closed})):
            previous.occurrences += 1
            previous.last_seen = max(previous.last_seen, ts)
            return previous
        evidence["binary_approval"] = approval.created
        if decision_id:
            evidence["binary_decision"] = {"id": decision_id, "closed": stamp}
    if key:
        # Learn from retained, strictly earlier observations, including reviewed findings.
        # This context informs triage only. An observation cannot grant approval.
        prior = db.execute(select(Finding.host_id, Finding.first_seen)
            .where(Finding.binary_key == key, Finding.first_seen >= ts-28*DAY,
                   Finding.first_seen < ts).order_by(Finding.first_seen.desc())
            .limit(1)).first()
        evidence["binary_history"] = {
            "window_days": 28, "previous_event": prior.first_seen if prior else None,
            "previous_on_same_host": prior.host_id == host.id if prior else None}
    # Fail visible. The insight worker routes new leads in a separate transaction.
    state = "expected" if approval else "new"
    if detector == "DS-BEH-001" and host.namespace != "demo" and priority == "review" and not approval:
        if stamp - ts > DAY:
            # A late arrival must never absorb a subsequent timely observation.
            state = "delayed"
            evidence["triage"] = {"route": "delayed", "reason": "over_24h_late", "at": stamp}
        else:
            evidence["triage"] = {"route": "pending"}
    finding = Finding(active_key=active_key if state == "new" else None, binary_key=key,
        state=state, created=stamp, closed=None if state == "new" else stamp,
        host_id=host.id, detector=detector,
        context=context, title=title, summary=summary, priority=priority,
        first_seen=ts, last_seen=ts, evidence=evidence)
    db.add(finding)
    db.flush()
    return finding


def execution_findings(db, host, process, cfg, clock, *, environment_cache=None, collection_mode=None):
    if process.created is None or process.created < clock - DAY:
        return
    meta = process.metadata_json
    flags, ref = meta.get("flags", {}), meta.get("reference", {})
    sample = {"process": {"guid": process.guid, "app": process.app,
              "image": meta.get("image", ""), "location": process.location,
              "parent": meta.get("parent", "unknown"), "parent_guid": meta.get("parent_guid", ""),
              "sha256": meta.get("sha256", ""), "event_time": process.created},
              "flags": flags, "reference": ref, "source": meta.get("pointer", {}),
              "limitations": meta.get("warnings", [])}
    if (cfg.execution_enabled and process.app in SCRIPT_APPS
            and flags.get("remote_reference") and flags.get("execution_primitive")):
        make_finding(db, host, "DS-EXEC-001", process.context, process.created,
            "Remote execution characteristics in " + process.app,
            "A scripting-capable process combines a remote reference with an execution primitive. "
            "Review the original command and launch context; automation can also produce this pattern.",
            sample, "high")
    # A distinct environment-relative discovery lens: no known TTP, fixed
    # suspicious-executable list or outbound network event is required.
    # Evaluate once for event 1, not on every later ProcessGuid network join.
    if environment_cache is not None:
        novelty = environment_novelty(
            db, host, process.app, meta.get("parent", "unknown"),
            process.location, ref, process.created, cfg, environment_cache)
        if novelty:
            evidence = {**sample, "environment": novelty}
            if collection_mode in ("normal", "catchup", "tail"):
                evidence["collection_mode"] = collection_mode
            title = (
                "Uncommon application for this environment"
                if novelty["category"] == "rare_application"
                else "Uncommon application launch relationship"
            )
            detail = (
                "is rarely observed on other covered endpoints."
                if novelty["category"] == "rare_application"
                else "has an uncommon parent and image-location pairing "
                     "among endpoints that run this application."
            )
            make_finding(
                db, host, "DS-BEH-001", digest(*novelty["identity"]),
                process.created, title,
                f"{process.app} has a locally new execution context and {detail} "
                "This is unexpected behavior, not a malicious verdict.",
                evidence,
            )

    network = process.network
    if (cfg.contextual_enabled and ref.get("confidence") == "established" and ref.get("local_new")
            and network.get("external") and network.get("initiated") is True
            and network.get("event_time", 0) >= process.created
            and (not ref.get("peer_qualified") or ref.get("peer_seen", 0) / max(1, ref.get("peer_eligible", 0)) < cfg.peer_common_fraction)
            and (process.location in USER_LOCATIONS or meta.get("parent") in UNUSUAL_PARENTS
                 or flags.get("encoded_argument"))):
        sample["network"] = network
        make_finding(db, host, "DS-EXEC-002", process.context,
            max(process.created, network.get("event_time", process.created)),
            "New launch context with outbound activity",
            f"{process.app} ran in a context not seen on this endpoint in the prior reference window, "
            "then initiated an external connection attributed to the same ProcessGuid.", sample)


def _preload_by_id(db, model, ids, chunk=500):
    rows = {}
    values = list(ids)
    for offset in range(0, len(values), chunk):
        for row in db.scalars(select(model).where(model.id.in_(values[offset:offset + chunk]))):
            rows[row.id] = row
    return rows


def ingest(db, events, namespace="default", batch_id=None, clock=None, cohort="unassigned",
           historical=False, on_progress=None,
           counter_state_key="behavioral_discovery_pipeline",
           last_ingest_state_key="last_ingest", baseline_incomplete=False, collection_mode=None):
    clock = now() if clock is None else clock
    cfg = policy(db)
    report = {"accepted": 0, "duplicates": 0, "outside_retention": 0,
              "future": 0, "context_limit": 0, "missing_guid": 0, "warnings": 0,
              "historical_process_state_skipped": 0,
              "historical_reference_queries_skipped": 0}
    if batch_id and db.get(BatchReceipt, batch_id):
        report["duplicates"], report["batch_replay"] = len(events), True
        return report
    receipt_capacity.check_capacity(db, cfg, clock, len(events))
    hosts, processes, coverage, behaviors, windows, sketches = {}, {}, {}, {}, {}, {}
    refs, context_counts = {}, {}
    environment_cache = {"behavioral_counts": {}}
    behavioral_counts = environment_cache["behavioral_counts"]
    historical_ref_keys = set()
    ids = [digest(namespace, e.id) for e in events]
    new_receipts = []
    known = set()
    for offset in range(0, len(ids), 500):
        known.update(db.scalars(select(Seen.id).where(Seen.id.in_(ids[offset:offset + 500]))))

    if on_progress:
        on_progress(0, len(events))
    # Delay prefetch until the first accepted execution of each UTC day.
    # Prior-day writes in a mixed-day chunk must be visible. Large manual
    # imports use the scalar path to bound SQL parameter counts.
    targets = {}
    day_counts = {}
    if not historical and len(events) <= 400:
        for e in events:
            if e.event_id == 1:
                targets.setdefault(int(e.ts) // DAY, {})[
                    host_key(namespace, e.host), execution_context(e)] = (e.app, e.parent, e.location)
    if not historical:
        # Live-mode was doing multiple SELECTs for almost every observation,
        # including repeated Host, Process, Coverage, BehaviorDay and Window
        # lookups. Preload the already-existing rows once per bounded chunk.
        # This does not precompute novelty references or change event order.
        live_host_ids = {host_key(namespace, e.host) for e in events}
        hosts.update(_preload_by_id(db, Host, live_host_ids))
        coverage.update(_preload_by_id(db, Coverage, {
            digest(host_key(namespace, e.host), int(e.ts) // DAY, e.event_id)
            for e in events
        }))
        processes.update(_preload_by_id(db, Process, {
            digest(host_key(namespace, e.host), e.guid)
            for e in events if e.guid
        }))
        behaviors.update(_preload_by_id(db, BehaviorDay, {
            digest(host_key(namespace, e.host), int(e.ts) // DAY, execution_context(e))
            for e in events if e.event_id == 1
        }))
        window_ids = set()
        for e in events:
            if e.event_id == 3 and e.initiated is True and ipaddress.ip_address(e.destination).is_global:
                start = int(e.ts) // WINDOW * WINDOW
                window_ids.add(digest(host_key(namespace, e.host), e.app,
                                      e.location, "ip", start))
            elif e.event_id == 22 and "." in e.query:
                start = int(e.ts) // WINDOW * WINDOW
                window_ids.add(digest(host_key(namespace, e.host), e.app,
                                      e.location, "domain", start))
        windows.update(_preload_by_id(db, Window, window_ids))
    if historical:
        host_ids = {host_key(namespace, e.host) for e in events}
        hosts.update(_preload_by_id(db, Host, host_ids))
        missing_hosts = {}
        for e in events:
            hid = host_key(namespace, e.host)
            if hid not in hosts and hid not in missing_hosts:
                missing_hosts[hid] = Host(id=hid, name=e.host, namespace=namespace,
                    first_seen=e.ts, last_seen=e.ts, cohort=cohort)
                db.add(missing_hosts[hid])
        if missing_hosts:
            db.flush()
            hosts.update(missing_hosts)
        coverage_ids = {
            digest(host_key(namespace, e.host), int(e.ts) // DAY, e.event_id)
            for e in events
        }
        coverage.update(_preload_by_id(db, Coverage, coverage_ids))

        behavior_ids = set()
        host_days = set()
        window_ids = set()
        for e in events:
            hid = host_key(namespace, e.host)
            day = int(e.ts) // DAY
            if e.event_id == 1:
                behavior_ids.add(digest(hid, day, execution_context(e)))
                host_days.add((hid, day))
            elif e.event_id == 3 and e.initiated is True and ipaddress.ip_address(e.destination).is_global:
                start = int(e.ts) // WINDOW * WINDOW
                window_ids.add(digest(hid, e.app, e.location, "ip", start))
            elif e.event_id == 22 and "." in e.query:
                start = int(e.ts) // WINDOW * WINDOW
                window_ids.add(digest(hid, e.app, e.location, "domain", start))
        behaviors.update(_preload_by_id(db, BehaviorDay, behavior_ids))
        windows.update(_preload_by_id(db, Window, window_ids))
        if host_days:
            host_values = {item[0] for item in host_days}
            day_values = {item[1] for item in host_days}
            for hid, day, count in db.execute(
                    select(BehaviorDay.host_id, BehaviorDay.day, func.count())
                    .where(BehaviorDay.host_id.in_(host_values), BehaviorDay.day.in_(day_values))
                    .group_by(BehaviorDay.host_id, BehaviorDay.day)):
                context_counts[(hid, day)] = count
        report["historical_fast_path"] = "reference-and-state-elision"
    for position, e in enumerate(sorted(events, key=lambda x: (x.ts, x.event_id != 1)), 1):
        if on_progress and position % 250 == 0:
            on_progress(position, len(events))
        receipt = digest(namespace, e.id)
        if receipt in known:
            report["duplicates"] += 1
            continue
        if e.ts < (int(clock) // DAY - cfg.baseline_days) * DAY:
            report["outside_retention"] += 1
            continue
        if e.ts > clock + 300:
            report["future"] += 1
            continue
        known.add(receipt)
        new_receipts.append(dict(id=receipt, namespace=namespace, received=clock))
        hid = host_key(namespace, e.host)
        if hid not in hosts:
            hosts[hid] = None if historical else db.get(Host, hid)
            if hosts[hid] is None:
                hosts[hid] = Host(id=hid, name=e.host, namespace=namespace,
                                  first_seen=e.ts, last_seen=e.ts, cohort=cohort)
                db.add(hosts[hid])
                if not historical:
                    db.flush()
        host = hosts[hid]
        host.first_seen, host.last_seen = min(host.first_seen, e.ts), max(host.last_seen, e.ts)
        day = int(e.ts) // DAY
        ckey = digest(hid, day, e.event_id)
        if ckey not in coverage:
            coverage[ckey] = None if historical else db.get(Coverage, ckey)
            if coverage[ckey] is None:
                coverage[ckey] = Coverage(id=ckey, host_id=hid, day=day, event_id=e.event_id, count=0)
                db.add(coverage[ckey])
        coverage[ckey].count += 1
        report["accepted"] += 1
        if e.event_id == 1:
            behavioral_counts["event1_accepted"] = behavioral_counts.get("event1_accepted", 0) + 1
            if historical:
                reason = "event1_historical_batch"
            elif e.ts < clock - DAY:
                reason = "event1_outside_live_horizon"
            else:
                reason = "event1_recent"
            behavioral_counts[reason] = behavioral_counts.get(reason, 0) + 1
        report["warnings"] += len(e.warnings)
        report["missing_guid"] += int(not e.guid)
        proc = None
        if e.guid and not historical:
            pkey = digest(hid, e.guid)
            if pkey not in processes:
                # Existing process rows were already loaded in bulk.
                processes[pkey] = Process(id=pkey, host_id=hid, guid=e.guid, last_seen=e.ts,
                        app=e.app, location=e.location, context="", metadata_json={}, network={})
                db.add(processes[pkey])
            proc = processes[pkey]
            proc.last_seen = max(proc.last_seen, e.ts)
        elif e.guid:
            report["historical_process_state_skipped"] += 1
        if e.event_id == 1:
            ctx = execution_context(e)
            rkey = (hid, ctx, day)
            if historical:
                if rkey not in historical_ref_keys:
                    historical_ref_keys.add(rkey)
                    report["historical_reference_queries_skipped"] += 1
                ref = {"historical_backfill": True, "reference_days": cfg.baseline_days,
                       "reference_before": day * DAY}
            else:
                if day in targets and day not in day_counts:
                    counts = _day_counts(db, list(targets[day]), day, cfg)
                    day_counts[day] = counts
                    candidates = {pattern for (host_id, context), pattern in targets[day].items()
                                  if counts[0].get(host_id, 0) >= cfg.minimum_days
                                  and (host_id, context) not in counts[1]}
                    prime_fleet_counts(db, namespace, candidates, day, cfg, environment_cache)
                    for host_id, _ in targets[day]:
                        context_counts[host_id, day] = counts[2].get(host_id, 0)
                if rkey not in refs:
                    refs[rkey] = reference(db, host, ctx, e.app, e.ts, cfg,
                                           counts=day_counts.get(day))
                ref = refs[rkey]
                if baseline_incomplete:
                    ref = {**ref, "historical_reference_incomplete": True}
            sample = {"image": e.image, "sha256": e.sha256, "parent": e.parent,
                      "parent_guid": e.parent_guid, "flags": e.flags,
                      "reference": ref, "pointer": e.pointer, "warnings": [
                          *e.warnings, *(
                              ["Historical catch-up is incomplete; baseline evidence may be partial."]
                              if baseline_incomplete else [])]}
            if not historical:
                if proc:
                    proc.created, proc.app, proc.location, proc.context = e.ts, e.app, e.location, ctx
                    proc.metadata_json = sample
                    execution_findings(db, host, proc, cfg, clock,
                                       environment_cache=environment_cache, collection_mode=collection_mode)
                else:
                    proxy = Process(guid="", created=e.ts, app=e.app, location=e.location,
                                    context=ctx, metadata_json=sample, network={})
                    execution_findings(db, host, proxy, cfg, clock,
                                       environment_cache=environment_cache, collection_mode=collection_mode)
            bkey = digest(hid, day, ctx)
            if bkey not in behaviors:
                behaviors[bkey] = None if historical else db.get(BehaviorDay, bkey, populate_existing=True)
                if behaviors[bkey] is None:
                    ck = (hid, day)
                    if ck not in context_counts:
                        context_counts[ck] = db.scalar(select(func.count()).select_from(BehaviorDay).where(
                            BehaviorDay.host_id == hid, BehaviorDay.day == day)) or 0
                    if context_counts[ck] >= cfg.maximum_contexts_per_host_day:
                        report["context_limit"] += 1
                        continue
                    context_counts[ck] += 1
                    if historical:
                        behaviors[bkey] = BehaviorDay(id=bkey, host_id=hid, day=day,
                            context=ctx, app=e.app, parent=e.parent, location=e.location,
                            count=0, first_seen=e.ts, last_seen=e.ts, sample=sample)
                        db.add(behaviors[bkey])
                    else:
                        # Explicit upsert avoids two ORM identities for a daily summary
                        # when a previously deleted demo/context identity is reloaded.
                        if db.bind.dialect.name == "postgresql":
                            from sqlalchemy.dialects.postgresql import insert
                        else:
                            from sqlalchemy.dialects.sqlite import insert
                        statement = insert(BehaviorDay).values(id=bkey, host_id=hid, day=day,
                            context=ctx, app=e.app, parent=e.parent, location=e.location,
                            count=0, first_seen=e.ts, last_seen=e.ts, sample=sample)
                        db.execute(statement.on_conflict_do_nothing(index_elements=[BehaviorDay.id]))
                        behaviors[bkey] = db.get(BehaviorDay, bkey, populate_existing=True)
            b = behaviors[bkey]
            if b is None:
                report["context_limit"] += 1
                continue
            b.count += 1
            b.first_seen, b.last_seen = min(b.first_seen, e.ts), max(b.last_seen, e.ts)
        elif e.event_id in {3, 22}:
            if e.event_id == 3:
                external = ipaddress.ip_address(e.destination).is_global
                if proc and external and e.initiated is True:
                    proc.network = {"external": True, "initiated": True, "destination": e.destination,
                        "port": e.port, "event_time": e.ts, "source": e.pointer,
                        "attribution": "same endpoint and ProcessGuid"}
                    execution_findings(db, host, proc, cfg, clock)
                if not external or e.initiated is not True:
                    continue
                kind, value = "ip", e.destination
            else:
                if "." not in e.query:
                    continue
                kind, value = "domain", service_group(e.query)
            start = int(e.ts) // WINDOW * WINDOW
            wkey = digest(hid, e.app, e.location, kind, start)
            if wkey not in windows:
                windows[wkey] = None if historical else db.get(Window, wkey)
                if windows[wkey] is None:
                    windows[wkey] = Window(id=wkey, host_id=hid, app=e.app, location=e.location,
                        kind=kind, start=start, count=0, sketch="", samples=[], reference_ok=True,
                        evaluated=historical)
                    db.add(windows[wkey])
                sketches[wkey] = Diversity(windows[wkey].sketch)
            elif wkey not in sketches:
                sketches[wkey] = Diversity(windows[wkey].sketch)
            w = windows[wkey]
            w.count += 1
            sketches[wkey].add(value)
            exact = e.destination if kind == "ip" else e.query
            if exact not in w.samples and len(w.samples) < 5:
                w.samples = [*w.samples, exact]
            if not historical:
                w.evaluated = False
    if on_progress:
        on_progress(len(events), len(events))
    # Historical preloading may include a window whose corresponding event is
    # later skipped as duplicate/outside retention. Only windows actually touched
    # during this batch have an in-memory Diversity sketch.
    for key, sketch in sketches.items():
        w = windows[key]
        w.sketch, w.distinct_count = sketch.encode(), sketch.estimate()
    # In-chunk duplicates were already handled in known. Bulk insert in this
    # same transaction to avoid autoflushing one receipt per reference query.
    if new_receipts:
        db.execute(Seen.__table__.insert(), new_receipts)
    if batch_id:
        db.add(BatchReceipt(id=batch_id, namespace=namespace, received=clock))
    # Persist only aggregated, non-identifying gate counts, transactionally
    # with the accepted observations. This prevents "0 findings" from being
    # mistaken for "no process events evaluated". Keep seven processing UTC days.
    if behavioral_counts:
        report["behavioral_pipeline"] = dict(behavioral_counts)
        current_day = int(clock) // DAY
        state = db.get(State, counter_state_key)
        previous = (state.value.get("by_day", {}) if state and
                    isinstance(state.value, dict) else {})
        retained = {}
        for key, row in previous.items():
            if not isinstance(row, dict):
                continue
            try:
                day_number = int(key)
            except (ValueError, TypeError):
                continue
            if current_day - 6 <= day_number <= current_day:
                retained[str(day_number)] = dict(row)
        today = retained.setdefault(str(current_day), {})
        for label, count in behavioral_counts.items():
            today[label] = int(today.get(label, 0)) + count
        set_state(db, counter_state_key, {
            "schema": 1, "by_day": retained, "last_updated": clock})
    db.flush()
    receipt_capacity.account(db, report["accepted"], len(events), cfg.maximum_receipts)
    set_state(db, last_ingest_state_key,
              {**report, "at": clock, "namespace": namespace})
    return report


def evaluate_windows(db, clock=None, limit=2000, host_ids=None):
    """DS-NET-001 is retired; keep this callable for existing worker imports.

    Historical network windows remain available to offline fleet analyses.
    No new network findings are generated and no network-evaluation query runs.
    """
    return 0


def maintenance(db, clock=None):
    clock = now() if clock is None else clock
    cfg = policy(db)
    day = int(clock) // DAY - cfg.baseline_days
    operations = [
        (Seen, Seen.received < clock - cfg.dedup_hours * 3600),
        (BatchReceipt, BatchReceipt.received < clock - (cfg.baseline_days + 1) * DAY),
        (BehaviorDay, BehaviorDay.day < day), (Coverage, Coverage.day < day),
        (Window, Window.start < day * DAY), (Process, Process.last_seen < clock - cfg.process_days * DAY),
        (Job, (Job.finished > 0) & (Job.finished < clock - 7 * DAY)),
        (LoginSession, LoginSession.expires < clock),
        (Finding, (Finding.closed.is_not(None)) & (Finding.closed < clock - cfg.closed_finding_days * DAY)),
        (BinaryApproval, BinaryApproval.expires <= clock),
        (Expectation, Expectation.expires < clock - 365 * DAY), (Audit, Audit.created < clock - 365 * DAY)]
    counts = {}
    for model, predicate in operations:
        counts[model.__tablename__] = db.execute(delete(model).where(predicate)).rowcount
    receipt_capacity.invalidate(db)
    set_state(db, "last_maintenance", {"at": clock, "deleted": counts})
    return counts