"""Operations query budget and accuracy, using only synthetic data."""
import re

import pytest
from sqlalchemy import event, text

from conftest import CLOCK
from test_web import browser, post
from deepsnout import operations
from deepsnout.analysis_progress import queue_groups, record_chunk
from deepsnout.db import (Host, Job, Process, Seen, Source, StagedBatch, State,
                          set_state, transaction)
from deepsnout.pipeline import queued_metrics
from deepsnout.receipt_capacity import KEY


def test_dashboard_read_budget_and_timings(browser, engine, caplog, monkeypatch):
    with transaction(engine) as db:
        set_state(db, KEY, 23456789)
        set_state(db, "unrelated", {"report": "private" * 5000})
        db.add(Source(id="s", name="synthetic-source", enabled=True,
                      checkpoint=CLOCK-3600, credential="private"))
        set_state(db, "splunk_tail:s", {"active": True, "checkpoint": CLOCK-120})
        db.flush()
        db.add(Job(kind="poll", source_id="s", payload={"origin": "synthetic-origin"},
                   report={"detail": "private"}))
    statements = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        statements.append(" ".join(statement.lower().replace('"', '').split()))

    monkeypatch.setattr(operations, "SLOW_MS", 0)
    app_engine = browser.app.state.engine
    event.listen(app_engine, "before_cursor_execute", capture)
    try:
        page = browser.get("/operations")
    finally:
        event.remove(app_engine, "before_cursor_execute", capture)
    assert page.status_code == 200
    assert "23,456,789</strong>event receipts" in page.text
    assert "≈ 23,456,789" not in page.text
    assert "synthetic-origin" in page.text and "private" not in page.text
    assert "Dashboard timings" in page.text
    assert "Calculate exact counts" in page.text
    for section in ("auth", "state", "retained", "queue", "alerts", "batches",
                    "jobs", "audit", "render", "total"):
        assert re.search(rf"{section};dur=\d+\.\d+", page.headers["Server-Timing"])
    messages = [r.message for r in caplog.records if r.name == "deepsnout.operations"]
    assert len(messages) == 1 and "Slow Operations" in messages[0]
    for private in ("synthetic", "private", "admin", "23456789", "SELECT"):
        assert private not in messages[0] + page.headers["Server-Timing"]
    for sql in statements:
        for model in operations.TABLES:
            assert f"from {model.__tablename__}" not in sql
        assert all(key not in sql for key in ("compressed_events", "jobs.report",
                                              "sources.credential", "sources.config"))
        if "from state " in sql:
            assert "where state.key in" in sql
    aggregates = [q for q in statements if "from staged_batches" in q and "sum(" in q]
    assert len(aggregates) == 1
    assert "store_bytes" in aggregates[0] and "min(" in aggregates[0]


def test_missing_counter_and_zero(db):
    counts, approximate = operations.retained_counts(db, {})
    assert counts[operations.AWAITING] is None
    if db.get_bind().dialect.name == "postgresql":
        assert approximate == {m.__tablename__ for m in operations.TABLES}
    else:
        assert not approximate and all(value is None for value in counts.values())
    counts, approximate = operations.retained_counts(db, {KEY: 0})
    assert counts["event_receipts"] == 0 and "event_receipts" not in approximate
    assert db.get(State, KEY) is None


def test_explicit_counts_only(browser, engine):
    with transaction(engine) as db:
        db.add(Host(id="h", name="synthetic", namespace="test", first_seen=1, last_seen=2))
        db.flush()
        for n in range(2):
            db.add(Process(id=str(n), host_id="h", guid=str(n), last_seen=2,
                           created=n or None))
        db.add(Seen(id="one", received=1))
        set_state(db, KEY, 999)
    assert browser.get("/operations/exact").status_code == 405
    assert browser.post("/operations/exact").status_code == 403
    page = post(browser, "/operations/exact")
    assert page.status_code == 200
    assert "exact;dur=" in page.headers["Server-Timing"]
    assert "2</strong>process contexts" in page.text
    assert "1</strong>Processes awaiting Event 1" in page.text
    assert "1</strong>event receipts" in page.text
    assert "0</strong>behavior days" in page.text
    with transaction(engine) as db:
        assert db.get(State, KEY).value == 999
    assert post(browser, "/accounts", username="viewer39",
                password="Synthetic only password here", role="viewer").status_code == 303
    post(browser, "/logout")
    browser.get("/login")
    post(browser, "/login", username="viewer39", password="Synthetic only password here")
    assert post(browser, "/operations/exact").status_code == 403


def test_postgres_concurrent_counts(browser, engine):
    if engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL advisory lock")
    with transaction(engine) as db:
        db.execute(text("SELECT pg_advisory_xact_lock(174220631)"))
        assert post(browser, "/operations/exact").status_code == 409
        assert browser.get("/operations").status_code == 200
    assert post(browser, "/operations/exact").status_code == 200


def test_queue_snapshot_per_shard_arrivals_and_oldest(db):
    stamp = CLOCK // 60 * 60
    for shard in (0, 1):
        record_chunk(db, shard, 1, stamp - (180 if shard == 0 else 300))
        record_chunk(db, shard, 240, stamp - 60)
    for i, (shard, status, age, lane) in enumerate([
        (0, "done", 180, "live"), (1, "done", 180, "live"),
        (0, "pending", 90, "backfill"), (1, "failed", 0, "live"),
    ]):
        db.add(StagedBatch(id=str(i), namespace="test", status=status, shard=shard,
                           lane=lane, collected_at=stamp-age, ingestion_clock=stamp,
                           event_count=120, processed=120 if status == "done" else 20,
                           store_bytes=33, content_sha256="a"*64))
    groups, progress = queue_groups(db, with_progress=True, clock=stamp)
    assert len(groups) == 4
    assert [s["net_drain_per_second"] for s in progress["shards"]] == [1, 0.5, None, None]
    assert progress["eta_seconds"] is None
    snapshot = queued_metrics(db, with_progress=True)
    assert snapshot["pending_events"] == 200 and snapshot["failed_batches"] == 1
    assert snapshot["stored_bytes"] == 132
    assert snapshot["lanes"]["live"]["pending_events"] == 100
    assert snapshot["analysis"]["shards"][1]["failed_batches"] == 1
    assert snapshot["oldest_batch_age_seconds"] >= 90
    assert "analysis" not in queued_metrics(db)
