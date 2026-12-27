"""Synthetic faults only. No memory exhaustion or storage allocation required."""
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from conftest import CLOCK, count, evt
from test_analysis_speed import stage
from test_web import browser, post
from deepsnout import pipeline, worker
from deepsnout.db import Seen, StagedBatch, set_state, transaction


PRIMARY = ('could not resize shared memory segment "/PostgreSQL.123456789" '
           'to 4194304 bytes: No space left on device')


def error(message=PRIMARY, state="53100"):
    root = Exception("confidential details")
    root.sqlstate = state
    root.diag = SimpleNamespace(message_primary=message)
    return OperationalError("SELECT confidential", {"private": PRIMARY}, root)


@pytest.mark.parametrize("message,state", [
    ('could not extend file "base/123/456": No space left on device', "53100"),
    ("No space left on device", "53100"), (None, "53100"),
    (PRIMARY + " extra", "53100"), (PRIMARY, "53200"),
    (PRIMARY.replace("/PostgreSQL.", "/other."), "53100"),
])
def test_no_retry_classification_from_ambiguous_or_unrelated_errors(message, state):
    failure = pipeline._safe_failure(error(message, state), "ingest-chunk",
                                     SimpleNamespace(shard=1, lane="live"), 5)
    assert not failure["shared_memory_full"]
    assert "confidential" not in str(failure) and "123456789" not in str(failure)


def test_retry_with_transaction_local_fallback_and_no_duplicate_events(engine, monkeypatch, browser):
    with transaction(engine) as db:
        pipeline.stage_observations(db, [evt(n=i, ts=CLOCK-100+i) for i in range(3)],
            batch_id="recover", source_id="synthetic", namespace="test",
            cohort="unassigned", collected_clock=CLOCK)
    clock = [CLOCK]
    monkeypatch.setattr(pipeline, "now", lambda: clock[0])
    real = worker.ingest_age_partitioned
    modes = []

    def injected(db, *args, **kwargs):
        postgres = engine.dialect.name == "postgresql"
        modes.append(db.scalar(text("SHOW max_parallel_workers_per_gather")) if postgres else None)
        result = real(db, *args, **kwargs)
        if len(modes) == 2:
            if postgres:
                # Drive the real psycopg diagnostic path without filling /dev/shm.
                db.execute(text("DO $$ BEGIN RAISE EXCEPTION '" + PRIMARY
                                + "' USING ERRCODE = '53100'; END $$"))
            raise error()
        return result

    monkeypatch.setattr(worker, "ingest_age_partitioned", injected)
    assert not pipeline.process_next_batch(engine, chunk_limit=1)
    with transaction(engine) as db:
        b = db.get(StagedBatch, "recover")
        assert b.status == "pending" and b.processed == count(db, Seen) == 1
        assert b.stats["retry_after"] == CLOCK + 5
        assert b.stats["last_failure"]["shared_memory_full"]
        assert "123456789" not in str(b.stats) + b.last_error
        assert pipeline.next_pending_batch(db) is None
    assert "Retry pending" in browser.get("/operations").text
    detail = browser.get("/analysis/batches/recover").text
    assert "Automatic retry 1 of 3" in detail and "/dev/shm" in detail
    assert "123456789" not in detail
    clock[0] += 5
    assert pipeline.process_next_batch(engine, chunk_limit=1)
    with transaction(engine) as db:
        b = db.get(StagedBatch, "recover")
        assert b.status == "done" and b.processed == count(db, Seen) == 3
        assert b.attempts == 1 and "retry_after" not in b.stats
    if engine.dialect.name == "postgresql":
        assert modes == [modes[0], modes[0], "0", modes[0]]
    assert "Recovered." in browser.get("/analysis/batches/recover").text
    assert "Retry pending" not in browser.get("/operations").text


def test_shared_memory_retry_limit_and_blocked_worker_indicators(engine, monkeypatch, browser):
    with transaction(engine) as db:
        stage(db, "blocked-test", shard=2)
        set_state(db, "worker_analysis_2", {"heartbeat": CLOCK, "state": "idle"})
    clock = [CLOCK]
    monkeypatch.setattr(pipeline, "now", lambda: clock[0])

    def fail(*args, **kwargs):
        raise error()

    monkeypatch.setattr(worker, "ingest_age_partitioned", fail)
    for delay in (5, 15, 45):
        assert not pipeline.process_next_batch(engine)
        with transaction(engine) as db:
            assert db.get(StagedBatch, "blocked-test").stats["retry_after"] == clock[0]+delay
        clock[0] += delay
    assert not pipeline.process_next_batch(engine)
    with transaction(engine) as db:
        b = db.get(StagedBatch, "blocked-test")
        assert b.status == "failed" and b.attempts == 4 and b.processed == 0
        stage(db, "live-test", shard=2, lane="live", n=2)
        assert pipeline.next_pending_batch(db).id == "live-test"
    page = browser.get("/operations").text
    assert "Backfill blocked" in page and "Worker reporting" in page
    assert "Routine polls and backfill stopped" in page
    response = browser.get("/api/pipeline/metrics")
    assert "blocked-test" not in response.text and "123456789" not in response.text
    row = response.json()["analysis"]["shards"][2]
    assert row["backfill_blocked"] and not row["live_blocked"]
    with transaction(engine) as db:
        db.get(StagedBatch, "live-test").status = "failed"
    assert "Live and backfill stopped" in browser.get("/operations").text
    row = browser.get("/api/pipeline/metrics").json()["analysis"]["shards"][2]
    assert row["live_blocked"] and row["backfill_blocked"]
    assert post(browser, "/analysis/batches/blocked-test/retry").status_code == 303
    with transaction(engine) as db:
        b = db.get(StagedBatch, "blocked-test")
        assert b.status == "pending" and "retry_count" not in b.stats
        assert pipeline.next_pending_batch(db) is None
