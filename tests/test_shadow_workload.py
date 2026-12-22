"""Synthetic shadow attribution, grouped workload and local-only samples."""
import json
from sqlalchemy import select

from conftest import CLOCK, DAY, DAY_START, baseline
from test_backlog import sample, PRIVATE
from test_binary_review import add
from test_environment_novelty import seed_fleet, findings
from test_realtime_pipeline import _Client, _source_with_tail
from test_web import browser
from deepsnout import backlog, promotion_shadow as shadow
from deepsnout.db import Source, StagedBatch, State, transaction
from deepsnout.engine import ingest
from deepsnout.pipeline import process_next_batch
from deepsnout.worker import enqueue, run_job, refresh_promotion_shadow

END = DAY_START // DAY


def lead(n, *, days=1, mode=None, **kwargs):
    row = sample(n, ts=DAY_START-days*DAY+300, **kwargs)
    row.id = f"private-{n:04d}"
    row.evidence["collection_mode"] = mode
    return backlog._lead(row)


def test_daily_signal_attribution_and_legacy_counts():
    flagged = lead(1, command="-enc x", mode="normal")
    plain = lead(2, sha="b"*64, mode="tail")
    legacy = lead(3, mode=PRIVATE)
    partial = lead(4, partial=True)
    late = lead(5, days=2)
    late.event -= DAY + 1
    catchup = lead(6, mode="catchup", partial=True)
    rows = [flagged, plain, legacy, partial, late, catchup,
            lead(7, days=0), lead(8, namespace="demo"), lead(9, detector="other")]
    result = shadow.report(rows, END)
    counts = result["counts"]
    assert counts == shadow.evaluate(rows, END)[0]
    assert counts["arrivals"] == 6 and counts["promoted"] == 1
    w = result["workload"]
    assert len(w["daily"]) == 30
    assert all(row["arrivals"] == 1 for row in w["by_stream"].values())
    assert w["daily"]["days_ago_01"]["promotion_signals"] == dict(
        new_binary=1, command_flags=1, different_sibling_set=0, new_parent=0, new_location=0)
    assert w["daily"]["days_ago_02"]["cards_by_stream"]["late"] == 1
    assert w["total"]["cards"] == 4
    assert w["discovery_signals"]["new_binary"] == 2
    for key in shadow.METRICS:
        assert w["total"][key] == sum(s[key] for s in w["by_stream"].values())
        assert w["total"][key] == sum(d[key] for d in w["daily"].values())
    assert PRIVATE not in json.dumps(result) and "private-" not in json.dumps(result)


def test_interval_overlap_mixed_outcomes_and_protected_identities():
    rows = [lead(i, days=d, mode="normal") for i, d in enumerate((6, 5, 4, 3, 1, 1))]
    for row in rows:
        row.arrival_card = "card"
    discovery, auto, first, repeat, other, reopened = rows
    auto.auto_expected = True
    first.closed = repeat.created + 1
    reopened.created += 10
    repeat.closed = reopened.created
    other.arrival_card = other.finding_id
    outcomes = {row: ("held", ()) for row in rows}
    outcomes[discovery] = ("discovery", ())
    outcomes[repeat] = ("promoted", ("new_parent", "new_location"))
    outcomes[reopened] = ("promoted", ("new_parent", "new_location"))
    w = shadow.workload(outcomes, END)
    total = w["total"]
    assert total["auto_expected"] == total["joined"] == 1
    assert total["cards"] == 3 and total["promoted_cards"] == 1 and total["held_cards"] == 2
    assert w["daily"]["days_ago_03"]["promotion_signals"]["new_parent"] == 1
    assert w["daily"]["days_ago_03"]["cards"] == 0
    assert total["peak_cards"] == 2
    assert shadow.report([lead(i, partial=True) for i in range(12)], END)[
        "workload"]["total"]["days_at_or_above_12"] == 1


def test_stratified_examples_are_stable_bounded_and_local_only():
    rows = [lead(i) for i in range(80)]
    rows[-1].state = "investigating"
    rows.extend([lead(90, days=29, sha="b"*64), lead(91, sha="b"*64),
                 lead(92, command="-enc x", sha="b"*64), lead(93, partial=True)])
    local = shadow.report(rows, END, local=True)
    examples = local["discovery_samples"]
    assert examples == shadow.report(list(reversed(rows)), END, local=True)["discovery_samples"]
    assert len(examples) == len({s["id"] for s in examples}) == 25
    assert examples[0]["state"] == "investigating"
    assert {tuple(s["signals"]) for s in examples} == {(), ("command_flags",), ("new_binary",)}
    assert "discovery_samples" not in shadow.report(rows, END)
    assert sum(local["workload"]["discovery_signals"].values()) == local["counts"]["discovery"]


def test_routine_poll_uses_backfill_lane_but_marks_finding_normal(engine, config, monkeypatch):
    sid = _source_with_tail(engine, config)
    monkeypatch.setattr("deepsnout.worker.now", lambda: CLOCK)
    with transaction(engine) as db:
        db.get(State, "splunk_tail:" + sid).value = {"active": False}
        db.get(Source, sid).checkpoint = CLOCK-120
        seed_fleet(db, namespace="test")
        ingest(db, baseline("workstation.example"), namespace="test", clock=CLOCK)
        job = enqueue(db, "poll", source_id=sid).id

    class NovelClient(_Client):
        def slice(self, start, end):
            from conftest import evt
            return [evt(n=1212, ts=CLOCK-75, Image=r"C:\Temp\novel.exe")], {"received": 1}, end

    assert run_job(engine, config, job, client_factory=NovelClient, defer_analysis=True)
    with transaction(engine) as db:
        batch = db.scalar(select(StagedBatch))
        assert batch.lane == "backfill" and batch.stats["collection_mode"] == "normal"
    assert process_next_batch(engine)
    with transaction(engine) as db:
        assert findings(db)[0].evidence["collection_mode"] == "normal"


def test_export_is_counts_only_and_page_links_local_examples(engine, config, browser):
    with transaction(engine) as db:
        f = add(db, "private-name.exe")
        f.created = f.first_seen = DAY_START-100
        fid, state, frozen = f.id, f.state, f.evidence
    refresh_promotion_shadow(engine, CLOCK)
    data = backlog.analyze_backlog(config, CLOCK)
    assert data["report_version"] == 3
    assert fid not in json.dumps(data) and "private-name" not in json.dumps(data)
    with transaction(engine) as db:
        snapshot = db.get(State, "promotion_shadow").value
        assert snapshot["workload"] == data["shadow_workload"]
        assert snapshot["discovery_samples"][0]["id"] == fid
        assert (findings(db)[0].state, findings(db)[0].evidence) == (state, frozen)
    page = browser.get("/binary-reviews")
    assert "Daily promotions and contributing signals" in page.text
    assert "Discovery samples" in page.text and "/findings/" + fid in page.text
    with transaction(engine) as db:
        db.get(State, "promotion_shadow").value = {
            k: v for k, v in snapshot.items() if k not in ("workload", "discovery_samples")}
    assert "Waiting for the first a37 snapshot" in browser.get("/binary-reviews").text


def test_delayed_group_keeps_matching_scope_and_isolates_protected_rows(engine, config):
    with transaction(engine) as db:
        for i, options in enumerate(({}, {}, {"parent": "different.exe"},
                                     {"priority": "high"}, {"command": "-enc x"})):
            f = add(db, f"synthetic{i}.exe", host=str(i), **options)
            f.created, f.first_seen = DAY_START-100, DAY_START-2*DAY
    data = backlog.analyze_backlog(config, CLOCK)
    assert data["promotion_shadow"]["held_over_24h_late"] == 5
    total = data["shadow_workload"]["total"]
    assert total["held_cards"] == 4 and total["joined"] == 1
    assert data["shadow_workload"]["by_stream"]["late"] == total
