"""Bounded per-shard throughput, measured in committed observations."""
import math
from sqlalchemy import func, select
from .db import StagedBatch, State, set_state, now

MINUTES = 15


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


def analysis_progress(db, clock=None):
    """Compare commits with new staging over the same complete UTC minutes."""
    clock = now() if clock is None else clock
    minute = int(clock // 60)
    pending = {shard: (int(n), failed) for shard, n, failed in db.execute(
        select(StagedBatch.shard, func.sum(StagedBatch.event_count - StagedBatch.processed),
               func.count().filter(StagedBatch.status == "failed"))
        .where(StagedBatch.status.in_(("pending", "failed"))).group_by(StagedBatch.shard))}
    rows = []
    for shard in range(4):
        remaining, failures = pending.get(shard, (0, 0))
        row = db.get(State, f"analysis_progress:{shard}")
        info = row.value if row else {}
        # Omit the initial partial minute and the minute in progress.
        start = max(minute - MINUTES, info.get("first", minute) + 1)
        seconds = (minute - start) * 60
        rate, net, eta = None, None, None
        if seconds >= 120:
            processed = sum(n for k, n in info["buckets"].items() if start <= int(k) < minute)
            arrivals = db.scalar(select(func.sum(StagedBatch.event_count)).where(
                StagedBatch.shard == shard, StagedBatch.collected_at >= start*60,
                StagedBatch.collected_at < minute*60)) or 0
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
    return {"shards": rows, "eta_seconds": eta}
