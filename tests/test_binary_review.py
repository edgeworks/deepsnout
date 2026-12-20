import re

import pytest
from sqlalchemy import select, inspect
from conftest import DAY, DAY_START, CLOCK
from test_web import browser, post
from test_backlog import sample
from deepsnout.db import (Audit, BinaryApproval, Finding, Host, State, User, initialize,
                          migrate_v5, transaction)
from deepsnout.engine import make_finding
from deepsnout.binary_review import binary_key, review_page, approve, revoke
from deepsnout.normalize import digest
from deepsnout.worker import refresh_promotion_shadow
from deepsnout.promotion_shadow import evaluate
from deepsnout.backlog import _lead, analyze_backlog


def add(db, name="tool.exe", host="host", **kwargs):
    row = sample(host, name, ts=CLOCK, **kwargs)
    h = db.get(Host, host)
    if not h:
        h = Host(id=host, name=host, namespace=row.namespace, first_seen=CLOCK, last_seen=CLOCK)
        db.add(h)
        db.flush()
    row.evidence["reference"]["confidence"] = "established"
    row.evidence["process"]["app"] = name
    return make_finding(db, h, row.detector, digest("application", name), CLOCK,
                        "Test finding", "Test summary", row.evidence, row.priority)


def test_binary_context_identity_and_exclusions(db):
    first = add(db)
    assert first.binary_key and add(db).occurrences == 2
    assert add(db, "renamed.exe", host="another").binary_key == first.binary_key
    assert add(db, host="third", namespace="other").binary_key != first.binary_key
    for kw in [dict(parent="changed.exe"), dict(sha="b"*64), dict(command="-enc test"),
               dict(partial=True), dict(priority="high"), dict(sha="")]:
        other = add(db, **kw)
        assert other.id != first.id and other.binary_key != first.binary_key
    for kw in [dict(sha="0"*64), dict(sha="no"), dict(parent="unknown"),
               dict(partial=True), dict(command="-enc test"), dict(priority="high")]:
        assert add(db, **kw).binary_key is None
    assert binary_key("demo", first.evidence) is None


def test_approval_rechecks_membership_and_retains_expected_matches(db):
    first = add(db)
    key = first.binary_key
    token = review_page(db, key, 1)["token"]
    second = add(db, "renamed.exe")
    with pytest.raises(ValueError, match="changed"):
        approve(db, key, token, "analyst", "Verified installation", 7)
    second.state = "investigating"
    with pytest.raises(ValueError, match="Protected"):
        approve(db, key, review_page(db, key, 1)["token"], "analyst", "Checked siblings", 7)
    second.state = "new"
    assert approve(db, key, review_page(db, key, 1)["token"], "analyst", "Checked siblings", 7) == 2
    assert first.state == second.state == "expected"
    rule = db.get(BinaryApproval, key)
    future = add(db, "future.exe")
    assert future.state == "expected" and future.active_key is None
    assert future.evidence["binary_approval"] == rule.created
    assert add(db, "future.exe").occurrences == 2
    assert add(db, "future.exe", parent="different.exe").state == "new"
    assert add(db, "future.exe", command="-enc x").state == "new"
    assert add(db, "future.exe", sha="b"*64).state == "new"
    rule.expires = CLOCK - 1
    assert add(db, "expired.exe").state == "new"
    revoke(db, key, "analyst")
    assert add(db, "after.exe").state == "new"


def test_inbox_review_gui(browser, engine):
    with transaction(engine) as db:
        key = add(db, "a.exe").binary_key
        add(db, "b.exe", host="host2")
    page = browser.get("/")
    assert page.status_code == 200 and "2 findings · 2 endpoints" in page.text
    assert "Binary family" not in browser.get("/?q=host").text
    url = "/binary-reviews/" + key
    detail = browser.get(url)
    assert "b.exe" in detail.text
    token = re.search('name="token" value="([^"]+)"', detail.text)[1]
    form = dict(confirm="MARK EXPECTED", token=token, reason="Checked packaging", days="14")
    assert browser.post(url+"/approve", data=form).status_code == 403
    assert post(browser, url+"/approve", **form).status_code == 303
    assert "Checked packaging" in browser.get("/binary-reviews").text
    with transaction(engine) as db:
        assert db.scalar(select(Audit).where(Audit.action == "binary.approved"))
        fid = add(db, "new-name.exe").id
        db.scalar(select(User)).role = "viewer"
    assert post(browser, url+"/revoke").status_code == 403
    assert post(browser, url+"/approve", **form).status_code == 403
    with transaction(engine) as db:
        db.scalar(select(User)).role = "analyst"
    assert post(browser, f"/findings/{fid}/state", state="investigating",
                reason="New evidence").status_code == 303
    with transaction(engine) as db:
        assert db.get(BinaryApproval, key) is None
        assert add(db, "post-revoke.exe").state == "new"


def test_existing_v4_upgrade_backfills_and_preserves_evidence(engine):
    with transaction(engine) as db:
        f = add(db)
        fid, evidence, active, key = f.id, f.evidence, f.active_key, f.binary_key
        db.get(State, "schema_version").value = 4
    with engine.begin() as conn:
        BinaryApproval.__table__.drop(conn)
        conn.exec_driver_sql("DROP INDEX ix_findings_binary_key")
        conn.exec_driver_sql("ALTER TABLE findings DROP COLUMN binary_key")
    with pytest.raises(RuntimeError, match="migrate-v5"):
        initialize(engine)
    assert "Indexed 1" in migrate_v5(engine)
    assert migrate_v5(engine) == "Schema is already v5"
    initialize(engine)
    assert "ix_findings_binary_key" in {i["name"] for i in inspect(engine).get_indexes("findings")}
    with transaction(engine) as db:
        f = db.get(Finding, fid)
        assert (f.evidence, f.state, f.active_key, f.binary_key) == (evidence, "new", active, key)


def test_shadow_diversity_workflows_deviations_and_no_lookahead():
    def point(days, sha, **kw):
        return _lead(sample(str(days), ts=DAY_START-days*DAY+100, sha=sha*64, **kw))
    history = [point(d, sha) for d in (10, 9) for sha in "ab"]
    history.append(point(8, "a", parent="another.exe"))
    arrivals = [point(3, "a"), point(3, "b"), point(2, "a"), point(2, "c"),
                point(1, "a", parent="other.exe", command="-enc x")]
    counts, _ = evaluate(history+arrivals, DAY_START//DAY)
    assert counts["recurring_workflow"] == 2
    assert counts["different_sibling_set"] == 2
    assert counts["multiple_known_parents"] == 3
    assert counts["promoted"] == 2
    assert counts["scored"] == 10
    later = point(1, "c")
    assert evaluate(history+arrivals+[later], DAY_START//DAY)[0]["promoted"] == 2


def test_scheduled_shadow_is_isolated_and_export_counts_only(engine, config, browser):
    with transaction(engine) as db:
        f = add(db, "private.exe", command="-enc x")
        f.created = f.first_seen = DAY_START - 100
        fid, active, evidence = f.id, f.active_key, f.evidence
    refresh_promotion_shadow(engine, CLOCK)
    with transaction(engine) as db:
        f = db.get(Finding, fid)
        assert (f.active_key, f.evidence, f.state) == (active, evidence, "new")
        state = db.get(State, "promotion_shadow").value
        assert state["samples"][0]["id"] == fid
    counts = analyze_backlog(config, CLOCK)["promotion_shadow"]
    assert counts == state["counts"] and all(type(n) is int for n in counts.values())
    assert fid in browser.get("/binary-reviews").text


def test_v4_active_identity_joins_only_the_same_behavior(db):
    first = add(db)
    original = digest("application", "tool.exe")
    first.context = original
    first.active_key = digest(first.host_id, first.detector, original)
    assert add(db).id == first.id
    assert add(db, parent="new.exe").id != first.id
    first.first_seen = CLOCK - DAY
    renamed = add(db, "newname.exe")
    assert renamed.evidence["binary_history"]["previous_event"] == CLOCK - DAY
    assert renamed.state == "new"
    assert renamed.binary_key == first.binary_key


def test_failed_shadow_does_not_change_findings(monkeypatch, engine):
    from deepsnout import promotion_shadow
    with transaction(engine) as db:
        fid = add(db).id
    def fail(*args):
        raise RuntimeError("synthetic failure")
    monkeypatch.setattr(promotion_shadow, "snapshot", fail)
    refresh_promotion_shadow(engine, CLOCK)
    with transaction(engine) as db:
        assert db.get(State, "promotion_shadow").value["status"] == "failed"
        assert db.get(Finding, fid).state == "new"
