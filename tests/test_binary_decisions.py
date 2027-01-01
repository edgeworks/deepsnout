"""Synthetic reviews, including delayed observations accepted after approval."""
import re
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest
from sqlalchemy import select
from test_binary_review import add
from test_web import browser, post
from deepsnout.binary_review import approve, history, review_page, revoke, undo
from deepsnout.db import Audit, BinaryApproval, Finding, User, transaction
from conftest import DAY


def submit(browser, key, **fields):
    url = "/binary-reviews/" + key
    page = browser.get(url).text
    assert 'value="28" selected' in page and "MARK EXPECTED" not in page
    assert "Review reason (optional)" in page and 'name="confirm"' not in page
    assert page.index('name="days"') < page.index('Member evidence')
    token = re.search('name="token" value="([^"]+)"', page)[1]
    return post(browser, url + "/approve", token=token, **fields)


def test_one_click_returns_to_inbox_even_with_another_family(browser, engine):
    with transaction(engine) as db:
        key = add(db).binary_key
        add(db, "other.exe")
        add(db, "singleton.exe", sha="b"*64)
        add(db, "blocked.exe", sha="c"*64).state = "investigating"
        add(db, "keep.exe", sha="c"*64)
        add(db, "keep2.exe", sha="c"*64)
        second = add(db, "second.exe", sha="d"*64).binary_key
        add(db, "second2.exe", sha="d"*64)
    response = submit(browser, key)
    assert response.status_code == 303
    url = response.headers["location"]
    assert url.startswith("/?decision=")
    assert "/binary-reviews/" + second in browser.get(url).text
    assert "Undo approval" in browser.get(url).text
    with transaction(engine) as db:
        rule = db.get(BinaryApproval, key)
        assert rule.reason == "" and rule.expires == rule.created + 28*DAY
        assert add(db, "delayed.exe").state == "expected"
    response = submit(browser, second, days=0, reason="OK")
    last = response.headers["location"]
    assert last.startswith("/?decision=")
    assert "reviewed findings only" in browser.get(last).text
    action = "/binary-decisions/" + last.split("=")[1] + "/undo"
    assert action in browser.get("/binary-reviews").text
    with transaction(engine) as db:
        assert not db.get(BinaryApproval, second)
        assert add(db, "later.exe", sha="d"*64).state == "new"
        assert history(db)[0][0]["reason"] == "OK"
    assert browser.post(action).status_code == 403
    with transaction(engine) as db:
        db.scalar(select(User)).role = "viewer"
    assert action not in browser.get("/binary-reviews").text
    assert post(browser, action).status_code == 403
    with transaction(engine) as db:
        db.scalar(select(User)).role = "analyst"
    back = post(browser, action)
    assert "Reopened 2 findings" in browser.get(back.headers["location"]).text
    assert post(browser, action).status_code == 400
    with transaction(engine) as db:
        assert review_page(db, second, 1)["size"] == 3
        assert db.get(BinaryApproval, key)


def test_undo_includes_automatic_matches_preserves_later_decisions(browser, engine):
    with transaction(engine) as db:
        original = add(db)
        key, first = original.binary_key, original.id
        changed = add(db, "edit.exe").id
    assert submit(browser, key, reason="x"*501).status_code == 400
    assert submit(browser, key, days=90).status_code == 400
    url = submit(browser, key, days=7).headers["location"]
    decision_id = url.split("=")[1]
    with transaction(engine) as db:
        auto = add(db)
        assert auto.id != first and auto.state == "expected"
        assert add(db).occurrences == 2
        auto_id = auto.id
        other = add(db, "different.exe", host="another").id
        untouched = add(db, "investigated.exe").id
    assert post(browser, f"/findings/{changed}/expect", reason="Checked by hand").status_code == 303
    assert post(browser, f"/findings/{untouched}/state", state="resolved", reason="Ticket").status_code == 303
    assert post(browser, "/binary-decisions/" + decision_id + "/undo").status_code == 303
    with transaction(engine) as db:
        assert not db.get(BinaryApproval, key)
        assert db.get(Finding, changed).state == "expected"
        assert db.get(Finding, untouched).state == "resolved"
        restored = [db.get(Finding, fid) for fid in [first, auto_id, other]]
        assert all(f.state == "new" and f.active_key and f.closed is None for f in restored)
        assert sum(f.occurrences for f in restored) == 4
        assert add(db).id == first
        assert add(db, "after.exe").state == "new"
        entry = db.scalar(select(Audit).where(Audit.action == "binary.undone"))
        assert entry.target == decision_id and entry.detail == "Reopened 3 findings"
    assert post(browser, f"/findings/{auto_id}/state", state="investigating",
                reason="Follow up").status_code == 303


def test_superseded_rule_legacy_and_revoke(db):
    key = add(db).binary_key
    approve(db, key, review_page(db, key, 1)["token"], "a")
    first = db.get(BinaryApproval, key)
    original = first.scope["decision_id"]
    stamp = str(first.created)
    future = add(db, "auto.exe")
    revoke(db, key, "a", expected_created=stamp)
    assert future.state == "expected"
    later = add(db)
    approve(db, key, review_page(db, key, 1)["token"], "b")
    current = db.get(BinaryApproval, key)
    with pytest.raises(ValueError, match="changed"):
        revoke(db, key, "a", expected_created=stamp)
    assert undo(db, original, "a") == 2
    assert later.state == "expected" and db.get(BinaryApproval, key) is current
    assert add(db, "still-matches.exe").state == "expected"
    old = Audit(action="binary.approved", actor="a", target=key, detail="1 reviewed, 7 days. ok")
    db.add(old)
    db.flush()
    with pytest.raises(ValueError, match="unavailable"):
        undo(db, old.id, "a")
    assert len(history(db)[0]) == 2


def test_concurrent_auto_match_is_included_in_undo(engine):
    if engine.dialect.name != "postgresql":
        pytest.skip("requires PostgreSQL row locks")
    with transaction(engine) as db:
        key = add(db).binary_key
        approve(db, key, review_page(db, key, 1)["token"], "analyst")
        decision = db.get(BinaryApproval, key).scope["decision_id"]

    started = Event()

    def reverse():
        with transaction(engine) as db:
            started.set()
            return undo(db, decision, "analyst")

    with ThreadPoolExecutor(max_workers=1) as pool:
        with transaction(engine) as db:
            assert add(db, "in-flight.exe").state == "expected"
            result = pool.submit(reverse)
            assert started.wait(timeout=5)
            assert not result.done()
        assert result.result(timeout=10) == 2


def test_undo_expired_rule_after_retention_and_later_arrival(db):
    first = add(db)
    key = first.binary_key
    approve(db, key, review_page(db, key, 1)["token"], "a")
    policy = db.get(BinaryApproval, key)
    decision = policy.scope["decision_id"]
    expired = add(db, "old.exe")
    db.delete(expired)
    policy.expires = policy.created
    newer = add(db)
    assert newer.state == "new"
    assert undo(db, decision, "a") == 1
    assert first.state == "new" and newer.active_key != first.active_key
    assert add(db).id == newer.id


def test_future_only_revoke_then_undo_from_history(browser, engine):
    with transaction(engine) as db:
        key = add(db).binary_key
    response = submit(browser, key, days=14, reason="OK")
    decision = response.headers["location"].split("=")[1]
    history_page = browser.get("/binary-reviews").text
    stamp = re.search('name="created" value="([^"]+)"', history_page)[1]
    action = "/binary-reviews/" + key + "/revoke"
    assert post(browser, action, created="stale").status_code == 400
    assert post(browser, action, created=stamp).status_code == 303
    with transaction(engine) as db:
        assert db.get(BinaryApproval, key) is None
        assert review_page(db, key, 1) is None
    assert post(browser, "/binary-decisions/" + decision + "/undo").status_code == 303
    assert "Reopened 1 finding" in browser.get("/binary-reviews").text


def test_review_across_pages_and_undo_chunks(db):
    from deepsnout.normalize import digest
    original = add(db)
    key = original.binary_key
    for i in range(502):
        context = digest("synthetic-app", i)
        db.add(Finding(host_id=original.host_id, detector=original.detector, context=context,
            binary_key=key, active_key=digest(original.host_id, original.detector, context),
            title="Synthetic", summary="Batch", first_seen=original.first_seen,
            last_seen=original.last_seen, evidence=original.evidence))
    last_page = review_page(db, key, 7)
    assert len(last_page["members"]) == 53 and last_page["size"] == 503
    assert approve(db, key, last_page["token"], "a") == 503
    assert undo(db, history(db)[0][0]["id"], "a") == 503
    assert review_page(db, key, 1)["size"] == 503
