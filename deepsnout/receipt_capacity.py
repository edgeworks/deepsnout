"""Transactionally account for the global receipt ceiling across shard writers.

PostgreSQL READ COMMITTED: do expensive analysis concurrently, then serialize
the final capacity check and counter update until the chunk commits. The
ledger, counter, cursor and findings all roll back together. SQLite retains
its inexpensive single-writer COUNT. All receipt deletes invalidate the cache.
"""
from sqlalchemy import delete, func, select, text
from .db import Seen, State

KEY = "receipt_count_v1"
LOCK = text("SELECT pg_advisory_xact_lock(174220630)")


class CapacityError(RuntimeError):
    pass


def invalidate(db):
    if db.get_bind().dialect.name == "postgresql":
        db.execute(LOCK)
        db.execute(delete(State).where(State.key == KEY))


def _count(db):
    return db.scalar(select(func.count()).select_from(Seen))


def _check(count, requested, limit):
    if count + requested > limit:
        raise CapacityError("Event-deduplication capacity reached. Run retention or raise the "
                            "capacity in Settings. The batch/checkpoint was not committed.")


def check_capacity(db, cfg, clock, requested):
    # Cheap early rejection. Never use an estimate or a process-local counter.
    count = None
    if db.get_bind().dialect.name == "postgresql":
        count = db.scalar(select(State.value).where(State.key == KEY))
    if count is None:
        count = _count(db)
    if count >= cfg.maximum_receipts:
        db.execute(delete(Seen).where(Seen.received < clock - cfg.dedup_hours * 3600))
        invalidate(db)
        count = _count(db)
    _check(count, requested, cfg.maximum_receipts)


def account(db, accepted, requested, limit):
    if not accepted or db.get_bind().dialect.name != "postgresql":
        return
    db.flush()
    db.execute(LOCK)
    # A separate statement sees any writer that committed while we waited.
    row = db.get(State, KEY, populate_existing=True)
    if row is None:
        # This transaction can already see its own new receipts.
        row = State(key=KEY, value=_count(db) - accepted)
        db.add(row)
    _check(row.value, requested, limit)
    row.value += accepted
    db.flush()
