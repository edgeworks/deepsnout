"""Synthetic family races, browser search links and source boundaries."""
from html import unescape
import re
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from conftest import CLOCK
from test_backlog import GUID
from test_binary_review import add
from test_web import browser, post
from test_worker import Client, source_job
from deepsnout import promotion, splunk_web
from deepsnout.db import Audit, BinaryApproval, Finding, Process, Source, User, transaction
from deepsnout.worker import run_job


def token(response):
    return re.search('name="token" value="([^"]+)"', response.text)[1]


def test_phase2_routes_family_before_open_and_before_approval(browser, engine):
    with transaction(engine) as db:
        first = add(db)
        second = add(db, "rename.exe", host="other")
    url = "/binary-reviews/" + first.binary_key
    assert url in browser.get("/").text
    old = token(browser.get(url))
    with transaction(engine) as db:
        assert promotion.route_pending(db, CLOCK) == {"discovery": 2}
    for result in [browser.get(url), post(browser, url+"/approve", token=old)]:
        assert result.status_code == 200
        assert "No open findings remain" in result.text and "Discovery" in result.text
        assert first.id in result.text and second.id in result.text
        assert "/approve" not in result.text and 'name="token"' not in result.text
    assert "Nothing was approved" in result.text
    assert browser.get("/binary-reviews/" + "0"*64).status_code == 404
    with transaction(engine) as db:
        assert not db.get(BinaryApproval, first.binary_key)
        assert db.get(Finding, first.id).state == "discovery"


def test_review_refresh_keeps_scope_and_requires_resubmission(browser, engine):
    with transaction(engine) as db:
        f = add(db)
    url = "/binary-reviews/" + f.binary_key
    old = token(browser.get(url))
    with transaction(engine) as db:
        add(db)
        second = add(db, "another.exe")
    response = post(browser, url+"/approve", token=old, days="0", reason="Look <again>")
    assert response.status_code == 200 and token(response) != old
    assert "Nothing was approved" in response.text and second.id in response.text
    assert 'value="0" selected' in response.text and "Look &lt;again&gt;" in response.text
    assert 'value="28" selected' not in response.text
    with transaction(engine) as db:
        assert db.get(Finding, f.id).state == db.get(Finding, second.id).state == "new"
        assert not db.scalar(select(Audit).where(Audit.action == "binary.approved"))
    assert post(browser, url+"/approve", token=token(response), days="0").status_code == 303
    with transaction(engine) as db:
        assert not db.get(BinaryApproval, f.binary_key)
        assert db.get(Finding, f.id).state == "expected"


def test_protected_and_page_disappears(browser, engine):
    with transaction(engine) as db:
        f = add(db)
    url = "/binary-reviews/" + f.binary_key
    result = browser.get(url+"?page=2")
    assert "Showing the first page" in result.text and f.id in result.text
    with transaction(engine) as db:
        db.get(Finding, f.id).state = "investigating"
    result = post(browser, url+"/approve", token=token(result))
    assert result.status_code == 200 and "protected finding" in result.text
    assert "/approve" not in result.text


BASE = "https://search.example:8000/proxy"


def searches(response):
    assert response.status_code == 200
    return [parse_qs(urlsplit(unescape(url)).query) for url in
            re.findall(r'href="(https://search.example:8000/proxy/en-US/app/search/search\?[^"]+)"',
                       response.text)]


def test_links_live_source_old_and_new_evidence(browser, engine, config):
    sid, _ = source_job(engine, config)
    with transaction(engine) as db:
        db.get(Source, sid).enabled = True
        f = add(db, namespace="test")
        f.evidence = dict(f.evidence, source={"index": "wef", "event_time": CLOCK-10},
                          process=dict(f.evidence["process"], guid=GUID, event_time=CLOCK-10))
        f.first_seen = CLOCK-1000
        second = add(db, "other.exe", namespace="test")
        second.evidence = dict(second.evidence, source={"index": "wef", "source_id": sid})
        second.last_seen = CLOCK+200
    detail = "/findings/" + f.id
    action = "/sources/" + sid + "/web-url"
    assert action in browser.get("/sources").text
    assert not searches(browser.get(detail))
    assert browser.post(action, data={"web_url": BASE}).status_code == 403
    assert post(browser, action, web_url=BASE+"/").status_code == 303
    assert BASE in browser.get("/sources").text
    result = browser.get(detail)
    assert f'href="/binary-reviews/{f.binary_key}">Review family' in result.text
    assert "What this does not tell us" not in result.text
    assert "Characteristics are evidence" not in result.text
    assert "Evidence snapshot and source references" in result.text
    assert 'rel="noopener noreferrer"' in result.text and "TEST-TOKEN" not in result.text
    assert searches(result) == [dict(q=[f'search index="wef" "{GUID}"'],
        earliest=[str(CLOCK-130)], latest=[str(CLOCK+111)])]
    group = searches(browser.get("/binary-reviews/" + f.binary_key))
    assert len(group) == 3
    assert group[0] == dict(q=['search index="wef" "' + 'a'*64 + '"'],
        earliest=[str(CLOCK-1120)], latest=[str(CLOCK+321)])
    with transaction(engine) as db:
        source = db.get(Source, sid)
        assert source.enabled and source.checkpoint == CLOCK-600
        db.add(Source(name="Overlap", namespace="test", config=source.config))
        assert BASE not in db.scalar(select(Audit).where(Audit.action == "source.web_url")).detail
    assert not searches(browser.get(detail))
    assert searches(browser.get("/findings/" + second.id))
    assert post(browser, action, web_url="").status_code == 303
    assert not searches(browser.get("/findings/" + second.id))
    with transaction(engine) as db:
        db.scalar(select(User)).role = "analyst"
    assert post(browser, action, web_url=BASE).status_code == 403


@pytest.mark.parametrize("url", ["http://search.example", "https://a@b", "https://x:99999",
    "https://x/?q=1", "https://x#frag", "https://x/../other", "https://x\\evil", "javascript:alert(1)"])
def test_reject_bad_web_url(url):
    with pytest.raises(ValueError):
        splunk_web.validate_base(url)


def test_constrained_terms_and_local_import(db):
    from deepsnout.db import Host
    f = add(db, namespace="test")
    h = db.get(Host, f.host_id)
    links = {("test", "wef"): {"one": BASE}}
    for index, sid in [('wef" | stats count', "one"), ("wef", ""), ("wef", "missing")]:
        f.evidence["source"] = {"index": index, "source_id": sid}
        assert not splunk_web.event_links(links, [(f, h)])
    f.evidence["source"] = {"index": "wef"}
    f.evidence["process"] = {"guid": 'a" | stats count', "sha256": "*"}
    assert not splunk_web.event_links(links, [(f, h)])


def test_poll_associates_source_with_process_pointer(engine, config):
    sid, jid = source_job(engine, config)
    assert run_job(engine, config, jid, client_factory=Client)
    with transaction(engine) as db:
        assert db.scalar(select(Process)).metadata_json["pointer"]["source_id"] == sid
