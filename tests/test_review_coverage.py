"""Synthetic coverage and live-versus-retrospective accounting."""
import json
from sqlalchemy import select
from conftest import DAY, DAY_START, CLOCK
from test_backlog import sample
from test_binary_review import add
from test_web import browser
from deepsnout import backlog, promotion_shadow
from deepsnout.binary_review import inbox_groups
from deepsnout.db import transaction, Host, Finding, State
from deepsnout.worker import refresh_promotion_shadow

END = DAY_START // DAY
T = DAY_START - DAY + 120


def lead(ts=T, **kwargs):
    return backlog._lead(sample("synthetic", ts=ts, **kwargs))


def test_previous_week_gate_explanations_and_complete_days():
    good = lead()
    delayed = lead()
    delayed.event = T - 300
    partial = lead(sha="", partial=True)
    partial.event = T - DAY
    missing = lead()
    missing.family = None
    bad_flags = lead()
    bad_flags.flags_known = False
    unknown = lead()
    unknown.family = (*unknown.family[:4], "unknown", *unknown.family[5:])
    late = lead()
    late.event = T - DAY - 1
    early = lead()
    early.event = DAY_START
    rows = [good, delayed, partial, missing, lead(sha=""), lead(parent="unknown"),
            unknown, bad_flags, late, early, lead(ts=DAY_START-30*DAY),
            lead(ts=DAY_START-30*DAY-1), lead(ts=DAY_START)]
    counts, _ = promotion_shadow.evaluate(rows, END)
    assert counts["arrivals"] == 11 and counts["complete_utc_days"] == 30
    assert counts["scored"] == 3 and counts["held_for_review"] == 8
    assert counts["last_7d_arrivals"] == 10
    assert counts["last_7d_old_held"] == 9
    assert counts["last_7d_held"] == 8
    assert counts["last_7d_delayed_scored"] == 1
    for reason in promotion_shadow.REASONS:
        assert counts["held_" + reason] == counts["last_7d_held_" + reason] == 1
    assert counts["discovery"] + counts["promoted"] == counts["scored"]


def test_delayed_evidence_uses_event_day_and_availability_cutoff():
    # An arrival on day 30 can be from day 31. Its oldest reference is day 59.
    event_start = DAY_START - 31*DAY
    candidate = lead(ts=event_start + DAY + 90, command="-enc x")
    candidate.event = candidate.created - DAY
    old = lead(ts=event_start-28*DAY)
    too_old = lead(ts=old.created-1)
    same_day = lead(ts=event_start+60)
    unavailable = lead(ts=event_start)
    unavailable.event -= 1
    rows = [candidate, same_day, unavailable, too_old]
    counts, _ = promotion_shadow.evaluate(rows, END)
    assert counts["delayed_scored"] == 1 and counts["new_binary"] == 1
    assert counts["promoted"] == 1
    counts, _ = promotion_shadow.evaluate(rows + [old], END)
    assert counts["new_binary"] == counts["promoted"] == 0
    assert counts["scored"] == 1


def test_holds_affect_workload_even_with_zero_promotions():
    counts, _ = promotion_shadow.evaluate([lead(partial=True) for _ in range(12)], END)
    assert counts["peak_promotions"] == 0
    assert counts["peak_including_held"] == 12
    assert counts["days_at_or_above_12_including_held"] == 1


def test_live_inbox_and_daily_reconstruction(engine, config, browser):
    with transaction(engine) as db:
        def item(name, when, close=None, **kwargs):
            f = add(db, name, **kwargs)
            f.created = f.first_seen = when
            if close:
                f.closed, f.state, f.active_key = close, "resolved", None
            return f
        # Old anchor closed within the window, with an overlapping second member.
        item("anchor.exe", T-70*DAY, T-3*DAY)
        item("joined.exe", T-4*DAY, T-2*DAY)
        item("joined-second.exe", T-3*DAY, T-2*DAY)
        item("new-episode.exe", T-DAY)
        item("renamed.exe", T)
        flagged = item("flagged.exe", T, priority="high")
        assert not flagged.binary_key
        item("demo.exe", T, host="demo-host", namespace="demo")
        auto = item("expected.exe", T, T+1)
        auto.state = "expected"
        auto.evidence = dict(auto.evidence, binary_approval=T-1)
        item("today.exe", DAY_START, sha="b"*64)
        db.flush()
        expected, _ = inbox_groups(db, select(Finding, Host).join(Host)
                                    .where(Finding.state.in_(backlog.OPEN)), 1)
    data = backlog.analyze_backlog(config, CLOCK)
    current = data["production_reviews"]
    assert current["inbox_open_reviews"] == expected == 4
    assert current["inbox_open_findings"] == 5
    assert current["inbox_demo_findings"] == 1
    assert current["inbox_grouped_cards"] == 1
    assert data["open"]["findings"] == 4
    arrival = current["reconstructed_30d"]
    assert arrival["findings_created"] == 6
    assert arrival["auto_expected"] == 1
    assert arrival["joined_open_card"] == 3
    assert arrival["new_reviews"] == 2
    assert arrival["daily_new_reviews"]["days_ago_01"] == 1
    assert arrival["daily_new_reviews"]["days_ago_02"] == 1
    assert len(arrival["daily_new_reviews"]) == 30
    assert "anchor.exe" not in json.dumps(data)
    refresh_promotion_shadow(engine, CLOCK)
    with transaction(engine) as db:
        snapshot = db.get(State, "promotion_shadow").value
        assert snapshot["production_reviews"] == current
        assert snapshot["counts"] == data["promotion_shadow"]
    page = browser.get("/binary-reviews")
    assert page.status_code == 200 and "Daily peak" in page.text
    assert "First reason for holding" in page.text and "Show all 30 days" in page.text


def test_no_presentation_of_old_seven_day_snapshot_as_new(engine, browser):
    with transaction(engine) as db:
        db.add(State(key="promotion_shadow", value={"status":"complete","counts":{"promoted":999}}))
    page = browser.get("/binary-reviews")
    assert "Waiting for the first 30-day snapshot" in page.text


def test_bridge_reconciles_legacy_exclusions():
    # Construct the previous total with a known mix. This is fixture data only.
    rows = [lead() for _ in range(13)] + [lead(partial=True) for _ in range(60)]
    for _ in range(200):
        r = lead()
        r.event -= 300
        rows.append(r)
    counts, _ = promotion_shadow.evaluate(rows, END)
    assert counts["last_7d_arrivals"] == 273
    assert counts["last_7d_old_held"] == 260
    assert counts["last_7d_held"] == counts["last_7d_held_partial_baseline"] == 60
    assert counts["last_7d_delayed_scored"] == 200
    assert counts["last_7d_scored"] == 213
