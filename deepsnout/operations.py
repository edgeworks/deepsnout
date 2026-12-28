"""Read-only Operations statistics and request-local latency measurements."""
import logging
from time import perf_counter

from sqlalchemy import bindparam, func, select, text, union_all

from .db import BehaviorDay, Finding, Host, Process, Seen, StagedBatch, State, Window
from .analysis_progress import ANALYSIS_STATES, SHARD_COUNT
from .receipt_capacity import KEY as RECEIPT_COUNT

LOG = logging.getLogger(__name__)
SLOW_MS = 1000
TABLES = (Host, Seen, Process, BehaviorDay, Window, Finding)
AWAITING = "Processes awaiting Event 1"


class Timings:
    """Only fixed section names and durations leave the request."""

    def __init__(self):
        self.start = self.last = perf_counter()
        self.parts = {}

    def mark(self, section):
        end = perf_counter()
        self.parts[section] = round((end - self.last) * 1000, 1)
        self.last = end

    def finish(self, response):
        self.mark("render")
        total = round((self.last - self.start) * 1000, 1)
        values = dict(self.parts, total=total)
        response.headers["Server-Timing"] = ", ".join(
            f"{key};dur={value}" for key, value in values.items())
        if total >= SLOW_MS:
            LOG.warning("Slow Operations request (ms) %s", values)
        return response


def dashboard_state(db, sources):
    keys = ["worker_ingest", "worker_insight", "last_maintenance", RECEIPT_COUNT]
    for shard in range(SHARD_COUNT):
        keys.extend((f"worker_analysis_{shard}", f"analysis_cursor:{shard}",
                     f"last_ingest:{shard}"))
    keys.extend("splunk_tail:" + s.id for s in sources if s.enabled)
    return dict(db.execute(select(State.key, State.value).where(State.key.in_(keys))).all())


def retained_counts(db, states):
    """Never trigger a receipt ledger rebuild or a live table scan here."""
    counts = {model.__tablename__: None for model in TABLES}
    if db.get_bind().dialect.name == "postgresql":
        estimates = text("""
            SELECT relname, n_live_tup FROM pg_catalog.pg_stat_user_tables
            WHERE schemaname = current_schema() AND relname IN :names
        """).bindparams(bindparam("names", expanding=True))
        counts.update(db.execute(estimates, {"names": list(counts)}).all())
    approximate = {key for key, value in counts.items() if value is not None}
    if states.get(RECEIPT_COUNT) is not None:
        counts[Seen.__tablename__] = states[RECEIPT_COUNT]
        approximate.discard(Seen.__tablename__)
    counts[AWAITING] = None
    return counts, approximate


def exact_counts(db):
    """One statement snapshot. Count missing Event 1 in the same process scan."""
    if db.get_bind().dialect.name == "postgresql":
        if not db.scalar(text("SELECT pg_try_advisory_xact_lock(174220631)")):
            return None
        db.execute(text("SET LOCAL max_parallel_workers_per_gather = 0"))
    columns = [
        (func.count() if model is Process else
         select(func.count()).select_from(model).scalar_subquery()).label(model.__tablename__)
        for model in TABLES
    ]
    columns.append(func.count().filter(Process.created.is_(None)).label(AWAITING))
    return dict(db.execute(select(*columns).select_from(Process)).mappings().one())


def recent_batches(db):
    """Use the (status, collected_at) index for each queue state."""
    batch = StagedBatch
    latest = []
    for status in (*ANALYSIS_STATES, "done"):
        top = select(batch.id, batch.status, batch.event_count, batch.processed,
                     batch.collected_at, batch.last_error, batch.shard, batch.lane
                     ).where(batch.status == status).order_by(batch.collected_at.desc()).limit(15)
        latest.append(select(top.subquery()))
    candidates = union_all(*latest).subquery()
    return db.execute(select(candidates).order_by(candidates.c.collected_at.desc()).limit(15)).all()
