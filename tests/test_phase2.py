"""Live routing, offline archive, and analyst ownership on both databases."""
import json

from sqlalchemy import select
from conftest import CLOCK, DAY, DAY_START
from test_binary_review import add
from test_web import browser, post
from deepsnout import promotion
from deepsnout.backlog import analyze_backlog
from deepsnout.binary_review import approve, review_page, undo
from deepsnout.db import Audit, Coverage, Finding, State, audit, transaction
from deepsnout.worker import tick_insight, refresh_promotion_shadow


def legacy(db, name, **kwargs):
    row = add(db, name, **kwargs)
    row.evidence = {k: v for k, v in row.evidence.items() if k != "triage"}
    return row


def test_archive_only_untouched_legacy_once(engine, browser):
    with transaction(engine) as db:
        old = legacy(db, "old.exe")
        old_id, evidence = old.id, old.evidence
        legacy(db, "protected.exe", priority="high")
        legacy(db, "investigate.exe").state = "investigating"
        legacy(db, "malicious.exe").state = "malicious"
        legacy(db, "demo.exe", host="demo", namespace="demo")
        touched = legacy(db, "manual.exe")
        audit(db, "analyst", "finding.new", touched.id, "Review again")
        new_id = add(db, "new.exe").id
        assert promotion.archive_legacy(db) == {"status": "preview", "eligible": 1}
        assert old.state == "new"
    with transaction(engine) as db:
        assert promotion.archive_legacy(db, confirm=True)["changed"] == 1
    with transaction(engine) as db:
        old = db.get(Finding, old_id)
        assert old.state == "archived" and old.closed and old.active_key is None
        assert old.evidence == evidence and db.get(Finding, new_id).state == "new"
        assert db.scalar(select(Audit).where(Audit.action == "phase2.archive"))
        assert add(db, "old.exe").id != old_id
        assert promotion.archive_legacy(db, confirm=True)["changed"] == 0
    assert old_id not in browser.get("/").text
    assert old_id in browser.get("/?status=archived").text
    assert old_id in browser.get("/findings/table?status=archived").text


def test_routing_visibility_and_repeats(browser, engine, config):
    with transaction(engine) as db:
        discovery = add(db, "quiet.exe")
        promoted = add(db, "interesting.exe", command="-enc x")
        late = add(db, "late.exe")
        late.first_seen = late.created - DAY - 1
        held = add(db, "missing.exe", sha="")
        high = add(db, "high.exe", priority="high")
        manual = add(db, "manual.exe")
        manual.state = "investigating"
        malicious = add(db, "bad.exe")
        malicious.state = "malicious"
    tick_insight(engine, config)
    with transaction(engine) as db:
        assert db.get(Finding, discovery.id).state == "discovery"
        assert db.get(Finding, late.id).state == "delayed"
        assert db.get(Finding, held.id).evidence["triage"]["reason"] == "missing_sha256"
        detail = db.get(Finding, promoted.id).evidence["triage"]
        assert detail["route"] == "promoted" and set(detail["signals"]) == {"new_binary", "command_flags"}
        assert promotion.route_pending(db, CLOCK) == {}
        assert add(db, "late.exe").id != late.id
    page = browser.get("/").text
    assert all(f.id in page for f in (promoted, held, high, manual, malicious))
    assert all(f.id not in page for f in (discovery, late))
    for route, f in (("promoted", promoted), ("held", held), ("delayed", late),
                     ("discovery", discovery)):
        assert f.id in browser.get("/?status=" + route).text
        assert f.id in browser.get("/findings/table?status=" + route).text
    assert post(browser, "/findings/" + discovery.id + "/state",
                state="investigating", reason="Check locally").status_code == 303
    assert discovery.id in browser.get("/").text


def test_reference_uses_archived_history_and_sibling_recheck(db):
    def create(group, sha, offset=0):
        f = add(db, f"{group}-{sha}.exe", sha=sha*64, host=str(group))
        f.first_seen = f.created = DAY_START - group*DAY + offset
        if group:
            f.state, f.active_key, f.closed = "archived", None, CLOCK
        return f
    for day in (2, 1):
        create(day, "a")
        create(day, "b")
    first = create(0, "c")
    assert promotion.route_pending(db, CLOCK) == {"discovery": 1}
    second = create(0, "a", 1)
    assert promotion.route_pending(db, CLOCK) == {"promoted": 1, "discovery": 1}
    assert first.state == "new" and first.active_key and first.closed is None
    assert first.evidence["triage"]["signals"] == ["new_binary", "different_sibling_set"]
    assert second.evidence["triage"]["signals"] == ["different_sibling_set"]


def test_manual_override_and_approval_undo(engine, browser):
    with transaction(engine) as db:
        f = add(db)
        approve(db, f.binary_key, review_page(db, f.binary_key, 1)["token"],
                "admin", decision_id="c"*32)
        assert add(db, "later.exe").state == "expected"
        undo(db, "c"*32, "admin")
        assert promotion.route_pending(db, CLOCK) == {}
        assert f.state == "new" and f.active_key
        other = add(db, "watch.exe")
    assert post(browser, "/findings/" + other.id + "/state", state="new",
                reason="Keep open").status_code == 303
    with transaction(engine) as db:
        assert promotion.route_pending(db, CLOCK) == {}
        assert db.get(Finding, other.id).state == "new"


def test_scan_limit_leaves_all_candidates_visible(engine, browser, monkeypatch):
    with transaction(engine) as db:
        fid = add(db).id
    monkeypatch.setattr(promotion, "MAX_ROWS", 0)
    promotion.refresh_routing(engine, CLOCK)
    with transaction(engine) as db:
        assert db.get(State, promotion.STATUS).value["status"] == "over_limit"
        assert db.get(Finding, fid).state == "new"
    assert fid in browser.get("/?status=pending").text
    assert "Routing over limit" in browser.get("/").text


def test_activity_and_live_workload(browser, engine, config):
    with transaction(engine) as db:
        for name, opts in [("private.exe", {}), ("other.exe", {"command":"-enc x"})]:
            f = add(db, name, **opts)
            f.first_seen = f.created = DAY_START - 20
        add(db, "demo.exe", host="demo", namespace="demo")
        for i, (host, event) in enumerate([("host", 1), ("host", 3), ("demo", 1)]):
            db.add(Coverage(id=str(i), host_id=host, day=DAY_START//DAY-1, event_id=event, count=1))
        assert promotion.route_pending(db, CLOCK) == {"promoted": 1, "discovery": 1}
    refresh_promotion_shadow(engine, CLOCK)
    with transaction(engine) as db:
        snapshot = db.get(State, "promotion_shadow").value
        assert snapshot["active_endpoints"]["days_ago_01"] == 1
    report = analyze_backlog(config, CLOCK)
    assert report["production_reviews"]["reconstructed_30d"]["new_reviews"] == 1
    assert "private.exe" not in json.dumps(report)
    assert "Reviews per 1,000" in browser.get("/binary-reviews").text


def test_late_does_not_absorb_live_and_manual_change_wins(db, monkeypatch):
    from deepsnout import engine
    monkeypatch.setattr(engine, "now", lambda: CLOCK + DAY + 1)
    delayed = add(db)
    assert delayed.state == "delayed" and delayed.active_key is None and delayed.closed
    monkeypatch.setattr(engine, "now", lambda: CLOCK + DAY)
    live = add(db)
    assert live.state == "new" and live.id != delayed.id
    original = promotion._arrival_day

    def analyst_action(session, day):
        changes = original(session, day)
        live.state = "investigating"
        session.flush()
        return changes

    monkeypatch.setattr(promotion, "_arrival_day", analyst_action)
    assert promotion.route_pending(db, CLOCK + DAY) == {}
    assert live.state == "investigating" and live.active_key


def test_archive_rollback_and_prior_day_reference(engine):
    import pytest
    with transaction(engine) as db:
        ids = []
        for i in (1, 2):
            f = legacy(db, f"old{i}.exe")
            f.created = f.first_seen = DAY_START - i*DAY
            ids.append(f.id)
    with pytest.raises(RuntimeError, match="abort"):
        with transaction(engine) as db:
            assert promotion.archive_legacy(db, confirm=True)["changed"] == 2
            raise RuntimeError("abort")
    with transaction(engine) as db:
        assert db.get(State, promotion.CUTOVER) is None
        assert all(db.get(Finding, fid).active_key for fid in ids)
        promotion.archive_legacy(db, confirm=True)
        new = add(db, "fresh.exe", parent="changed.exe", command="-enc x")
        assert promotion.route_pending(db, CLOCK) == {"promoted": 1}
        assert new.evidence["triage"]["signals"] == ["new_parent", "command_flags"]
