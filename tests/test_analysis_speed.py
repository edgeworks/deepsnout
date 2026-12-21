"""Synthetic replay, recovery, concurrency and queue estimates."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import select

from conftest import CLOCK, DAY, DAY_START, baseline, count, evt
from test_environment_novelty import seed_fleet
from test_realtime_pipeline import _host
from deepsnout import engine as detector, pipeline, receipt_capacity, worker
from deepsnout.analysis_progress import analysis_progress, record_chunk
from deepsnout.db import (Coverage, Finding, Process, Seen, StagedBatch, State,
                          transaction, policy, set_state)


def stage(db, token, shard=0, lane="backfill", n=1):
    pipeline.stage_observations(
        db, [evt(host=_host(shard), n=n, ts=CLOCK-10)], batch_id=token,
        source_id="test", namespace="test", cohort="unassigned",
        collected_clock=CLOCK, lane=lane)


def test_bulk_matches_scalar_at_midnight_and_preserves_evidence(db, monkeypatch):
    # Replay the exact same records against the same snapshot using savepoints.
    seed_fleet(db)
    detector.ingest(db, baseline("subject"), clock=DAY_START+60, historical=True)
    old = evt(host="subject", ts=DAY_START-10, n=180, Image=r"C:\Temp\old.exe")
    records = [evt(host="subject", ts=DAY_START+1, n=181, Image=old.image), old,
               evt(host="subject", ts=DAY_START+2, n=182, Image=r"C:\Temp\first.exe"),
               evt(host="subject", ts=DAY_START+3, n=183, ParentImage=r"C:\new.exe"),
               evt(host="subject", ts=DAY_START+4, n=184, Image=r"C:\Temp\second.exe")]
    records.append(records[2])

    def replay():
        checkpoint = db.begin_nested()
        report = detector.ingest(db, records, clock=DAY_START+60, baseline_incomplete=True)
        leads = {f.context: (f.detector, f.occurrences, f.evidence)
                 for f in db.scalars(select(Finding))}
        refs = {p.guid: p.metadata_json for p in db.scalars(select(Process))}
        checkpoint.rollback()
        return report, leads, refs

    bulk = replay()
    original = detector.reference
    def scalar(*args, **kwargs):
        return original(*args)
    monkeypatch.setattr(detector, "reference", scalar)
    monkeypatch.setattr(detector, "prime_fleet_counts", lambda *args: None)
    assert replay() == bulk
    report, leads, refs = bulk
    assert report["duplicates"] == 1
    assert refs[records[0].guid]["reference"]["prior_context_days"] == 1
    assert {e["environment"]["category"] for _, _, e in leads.values()} == {
        "rare_application", "rare_launch_relationship"}
    assert all(e["reference"]["historical_reference_incomplete"] for _, _, e in leads.values())


class Contention(Exception):
    sqlstate = "40P01"


def test_transient_retry_preserves_offset_and_live_preempts(engine, monkeypatch):
    with transaction(engine) as db:
        stage(db, "old")
    clock = [CLOCK]
    monkeypatch.setattr(pipeline, "now", lambda: clock[0])
    real = worker.ingest_age_partitioned
    def contention(*args, **kwargs):
        real(*args, **kwargs)
        raise Contention("secret")
    monkeypatch.setattr(worker, "ingest_age_partitioned", contention)
    assert not pipeline.process_next_batch(engine)
    with transaction(engine) as db:
        batch = db.get(StagedBatch, "old")
        assert batch.status == "pending" and batch.processed == 0
        assert "secret" not in str(batch.stats)
        assert count(db, Seen) == 0
        assert db.get(State, "analysis_progress:0") is None
        assert pipeline.next_pending_batch(db) is None
        stage(db, "fresh", lane="live", n=2)
    monkeypatch.setattr(worker, "ingest_age_partitioned", real)
    assert pipeline.process_next_batch(engine)
    assert not pipeline.process_next_batch(engine)
    clock[0] += 6
    assert pipeline.process_next_batch(engine)
    with transaction(engine) as db:
        assert count(db, Seen) == 2
        batch = db.get(StagedBatch, "old")
        assert batch.status == "done" and batch.attempts == 1
        assert "retry_after" not in batch.stats
        assert sum(db.get(State, "analysis_progress:0").value["buckets"].values()) == 2


@pytest.mark.parametrize("sqlstate,attempts", [("40001", 4), ("55P03", 4), ("53100", 1),
                                               ("23505", 1), (None, 1)])
def test_bounded_retries_and_no_lane_bypass(engine, monkeypatch, sqlstate, attempts):
    with transaction(engine) as db:
        stage(db, "first", lane="live")
        stage(db, "second", n=2)
    clock = [CLOCK]
    monkeypatch.setattr(pipeline, "now", lambda: clock[0])
    def error(*args, **kwargs):
        exc = Contention()
        exc.sqlstate = sqlstate
        raise exc
    monkeypatch.setattr(worker, "ingest_age_partitioned", error)
    for i in range(attempts):
        assert not pipeline.process_next_batch(engine)
        with transaction(engine) as db:
            row = db.get(StagedBatch, "first")
            assert row.processed == 0 and row.attempts == i+1
            assert pipeline.next_pending_batch(db) is None
            if i < attempts-1:
                clock[0] += pipeline.RETRY_DELAYS[i]
                assert row.status == "pending" and row.stats["retry_after"] == clock[0]
            else:
                assert row.status == "failed" and "retry_after" not in row.stats
                pipeline.retry_failed_batch(db, row.id)
                assert "retry_count" not in row.stats


def test_shard_rates_exclude_partial_minutes_and_arrivals(db):
    stamp = CLOCK // 60 * 60
    for shard in (0, 2):
        stage(db, str(shard), shard=shard)
        row = db.get(StagedBatch, str(shard))
        row.collected_at = stamp - 90
        row.event_count = 120
        record_chunk(db, shard, 999, stamp-180)
        record_chunk(db, shard, 240 if shard == 0 else 360, stamp-60)
        record_chunk(db, shard, 100, stamp)
    progress = analysis_progress(db, stamp)
    assert progress["eta_seconds"] == 120
    entry = progress["shards"][0]
    assert (entry["net_drain_per_second"], entry["events_per_second"]) == (1, 2)
    assert progress["shards"][2]["eta_seconds"] == 60
    assert analysis_progress(db, stamp+185)["eta_seconds"] is None
    db.get(StagedBatch, "0").event_count = 300
    assert analysis_progress(db, stamp)["eta_seconds"] is None
    db.get(StagedBatch, "0").status = "failed"
    assert analysis_progress(db, stamp)["shards"][0]["failed_batches"] == 1


def test_four_parallel_postgres_workers(engine, config):
    if engine.dialect.name != "postgresql":
        pytest.skip("independent PostgreSQL transactions")
    with transaction(engine) as db:
        for shard in range(4):
            stage(db, str(shard), shard, n=100+shard)
    ready = Barrier(4, timeout=20)
    def run(shard):
        with worker.worker_lock(engine, config, f"analysis:{shard}") as guard:
            ready.wait()
            return worker.tick_analysis(engine, config, guard, [shard])
    with ThreadPoolExecutor(4) as pool:
        assert all(list(pool.map(run, range(4))))
    with transaction(engine) as db:
        assert count(db, Seen) == count(db, Coverage) == 4
        assert db.get(State, receipt_capacity.KEY).value == 4
        assert all(b.processed == b.event_count for b in db.scalars(select(StagedBatch)))
        detector.maintenance(db, clock=CLOCK+3*DAY)
        assert count(db, Seen) == 0
        detector.ingest(db, [evt(n=201)], clock=CLOCK)
        assert db.get(State, receipt_capacity.KEY).value == 1


def test_postgres_capacity_race_rolls_back_one_writer(engine, monkeypatch):
    if engine.dialect.name != "postgresql":
        pytest.skip("independent PostgreSQL transactions")
    with transaction(engine) as db:
        cfg = policy(db)
        cfg.maximum_receipts = 10000
        set_state(db, "policy", cfg.model_dump())
        db.execute(Seen.__table__.insert(), [
            dict(id=str(i), received=CLOCK, namespace="seed") for i in range(9999)])
    ready = Barrier(2, timeout=20)
    real = receipt_capacity.account
    def together(*args):
        ready.wait()
        real(*args)
    monkeypatch.setattr(receipt_capacity, "account", together)
    def run(shard):
        try:
            with transaction(engine) as db:
                detector.ingest(db, [evt(host=_host(shard), n=400+shard)], clock=CLOCK,
                                counter_state_key=str(shard), last_ingest_state_key=f"last{shard}")
        except detector.CapacityError:
            return False
        return True
    with ThreadPoolExecutor(2) as pool:
        assert sorted(pool.map(run, [0, 1])) == [False, True]
    with transaction(engine) as db:
        assert count(db, Seen) == db.get(State, receipt_capacity.KEY).value == 10000
        assert count(db, Coverage) == 1


def test_successful_analysis_rechecks_queue_without_sleep(engine, config, monkeypatch):
    calls = []
    class EndLoop(BaseException):
        pass
    def tick(*args, **kwargs):
        calls.append("tick")
        return len(calls) == 1
    def sleep(seconds):
        calls.append(seconds)
        raise EndLoop()
    monkeypatch.setattr(worker, "tick_analysis", tick)
    monkeypatch.setattr(worker.time, "sleep", sleep)
    with pytest.raises(EndLoop):
        worker.run_role(engine, config, "analysis", [0])
    assert calls == ["tick", "tick", 3]


def test_known_receipts_and_prior_observations_do_not_scale_queries(engine):
    from sqlalchemy import event
    with transaction(engine) as db:
        detector.ingest(db, [evt(n=900)], clock=CLOCK)
    sql = []
    def track(conn, cursor, statement, *args):
        sql.append(" ".join(statement.lower().split()))
    event.listen(engine, "before_cursor_execute", track)
    try:
        with transaction(engine) as db:
            rows = [evt(n=1000+i, Image=rf"C:\Temp\tool{i}.exe") for i in range(30)]
            result = detector.ingest(db, rows + [evt(n=900)], clock=CLOCK)
            assert result["duplicates"] == 1 and result["accepted"] == 30
    finally:
        event.remove(engine, "before_cursor_execute", track)
    assert len([s for s in sql if "count(distinct(coverage.day))" in s]) == 1
    if engine.dialect.name == "postgresql":
        assert not any("count(*)" in s and "from event_receipts" in s for s in sql)


def test_group_health_requires_both_independent_writers(monkeypatch, engine, config):
    from test_cli import invoke
    from deepsnout.db import now
    for i in (0, 2):
        with transaction(engine) as db:
            set_state(db, f"worker_analysis_{i}", {"heartbeat": now()})
        with pytest.raises(SystemExit) as result:
            invoke(monkeypatch, config, "worker-health", "--role", "analysis", "--shards", "0,2")
        assert result.value.code == (1 if i == 0 else 0)
