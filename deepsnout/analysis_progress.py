"""Bounded per-shard throughput, measured in committed observations."""
import math
from sqlalchemy import case, func, select
from .db import StagedBatch, State, set_state, now

MINUTES = 15
SHARD_COUNT = 4  # Changing this requires an explicit resharding migration.
ANALYSIS_STATES = ("pending", "failed")


def record_chunk(db, shard, count, clock=None):
    """Persist with the cursor. An aborted or replayed chunk adds no progress."""
    clock = now() if clock is None else clock
    minute = int(clock // 60)
    key = f"analysis_progress:{shard}"
    row = db.get(State, key)
    data = row.value if row else {}
    buckets = {k: v for k, v in data.get("buckets", {}).items()
               if minute - MINUTES <= int(k) <= minute}
    first = data.get("first", minute)
    if not buckets or first > minute:
        first = minute
    buckets[str(minute)] = buckets.get(str(minute), 0) + count
    set_state(db, key, {"first": first, "buckets": buckets, "last": clock})


def queue_groups(db, *, with_progress=False, clock=None):
    """Aggregate stored bytes, backlog and optional arrivals in one batch scan."""
    clock = now() if clock is None else clock
    minute = int(clock // 60)
    batch = StagedBatch
    keys = (batch.lane, batch.status, batch.shard)
    statement = select(
        *keys, func.count().label("batches"),
        func.sum(batch.event_count - batch.processed).label("remaining"),
        func.min(batch.collected_at).label("oldest"),
        func.sum(batch.store_bytes).label("stored"),
    ).group_by(*keys)
    if not with_progress:
        return db.execute(statement).all(), None

    names = [f"analysis_progress:{shard}" for shard in range(SHARD_COUNT)]
    states = dict(db.execute(select(State.key, State.value).where(State.key.in_(names))).all())
    # The initial partial minute and the current minute are excluded per shard.
    starts = {i: max(minute - MINUTES, states.get(key, {}).get("first", minute) + 1)
              for i, key in enumerate(names)}
    start_time = case({i: start * 60 for i, start in starts.items()}, value=batch.shard)
    arrival_sum = func.sum(batch.event_count).filter(
        batch.collected_at >= start_time, batch.collected_at < minute * 60)
    groups = db.execute(statement.add_columns(arrival_sum.label("arrivals"))).all()

    rows = []
    for shard, key in enumerate(names):
        info = states.get(key, {})
        start = starts[shard]
        selected = [g for g in groups if g.shard == shard]
        remaining = sum(int(g.remaining) for g in selected if g.status in ANALYSIS_STATES)
        failures = sum(g.batches for g in selected if g.status == "failed")
        seconds = (minute - start) * 60
        rate, net, eta = None, None, None
        if seconds >= 120:
            processed = sum(n for k, n in info["buckets"].items() if start <= int(k) < minute)
            arrivals = sum(int(g.arrivals or 0) for g in selected)
            rate = round(processed / seconds, 2)
            net = round((processed - arrivals) / seconds, 2)
            if remaining and not failures and processed > arrivals and 0 <= clock - info["last"] < 180:
                eta = math.ceil(remaining * seconds / (processed - arrivals))
        rows.append(dict(shard=shard, remaining=remaining, failed_batches=failures,
                         minutes=max(0, seconds // 60), events_per_second=rate,
                         net_drain_per_second=net, eta_seconds=eta))
    active = [r for r in rows if r["remaining"]]
    eta = (max(r["eta_seconds"] for r in active)
           if active and all(r["eta_seconds"] is not None for r in active) else None)
    return groups, {"shards": rows, "eta_seconds": eta}


def analysis_progress(db, clock=None):
    return queue_groups(db, with_progress=True, clock=clock)[1]
