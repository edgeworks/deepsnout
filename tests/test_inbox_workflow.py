"""Exercise navigation via rendered links, including nested, independent pages."""
from html import unescape
import re
from urllib.parse import parse_qs, urlencode, urlsplit

from sqlalchemy import select

from conftest import CLOCK
from deepsnout.db import Audit, Expectation, Finding, User, transaction
from test_binary_review import add
from test_web import browser, post


def links(response, prefix):
    assert response.status_code == 200
    return [unescape(url) for url in re.findall(r'(?:href|action)="([^"]+)"', response.text)
            if unescape(url).startswith(prefix)]


def cards(response):
    assert response.status_code == 200
    return [unescape(url) for url in re.findall(r'class="finding-card" href="([^"]+)"', response.text)]


def test_notes_optional_and_audited_return_to_exact_view(browser, engine):
    endpoint = "north & test+1"
    with transaction(engine) as db:
        f = add(db, host=endpoint)
    listing = "/?" + urlencode(dict(status="new", q=endpoint, order="asc"))
    detail, = cards(browser.get(listing))
    # Visiting another inbox view must not override a previous tab.
    browser.get("/?status=all&order=desc")
    page = browser.get(detail)
    assert links(page, listing) == [listing, listing]  # Sidebar and back link
    assert "Investigation note (optional)" in page.text
    assert 'name="reason" required' not in page.text and 'minlength="5"' not in page.text
    action, = links(page, f"/findings/{f.id}/state")
    assert browser.post(action, data={"state": "resolved"}).status_code == 403
    assert post(browser, action, state="invalid").status_code == 400
    for state in ("investigating", "new", "malicious"):
        response = post(browser, action, state=state)
        assert response.status_code == 303 and response.headers["location"] == detail
    response = post(browser, action, state="resolved", reason="OK")
    assert response.status_code == 303 and response.headers["location"] == listing
    assert not cards(browser.get(listing))
    with transaction(engine) as db:
        assert db.get(Finding, f.id).active_key is None
        entries = {a.action: a.detail for a in db.scalars(select(Audit).where(Audit.target == f.id))}
        assert entries["finding.resolved"] == "OK" and entries["finding.malicious"] == ""


def test_scoped_expectation_preview_cancel_and_return(browser, engine):
    with transaction(engine) as db:
        f = add(db)
    listing = "/?status=new&order=desc"
    detail, = cards(browser.get(listing))
    preview, = links(browser.get(detail), f"/findings/{f.id}/expect")
    page = browser.get(preview)
    assert preview in links(page, preview) and detail in links(page, detail)
    assert "Reason (optional)" in page.text and "minlength=" not in page.text
    assert post(browser, preview, days="91").status_code == 400
    result = post(browser, preview, days="7")
    assert result.status_code == 303 and result.headers["location"] == listing
    with transaction(engine) as db:
        rule = db.scalar(select(Expectation))
        assert rule.reason == "" and rule.owner == "admin"
        assert db.get(Finding, f.id).state == "expected"


def test_sort_uses_card_timestamp_for_both_views(browser, engine):
    with transaction(engine) as db:
        oldest = add(db, "old.exe")
        latest = add(db, "latest.exe")
        oldest.last_seen = CLOCK-900
        latest.last_seen = CLOCK
        oldest.evidence = dict(oldest.evidence, triage={"route": "promoted"})
        urgent = add(db, "urgent.exe", priority="high")
        urgent.last_seen = CLOCK-300
        early = add(db, "early.exe", sha="c"*64)
        early.last_seen = CLOCK-600
    def paths(url):
        return [urlsplit(link).path for link in cards(browser.get(url))]
    group = "/binary-reviews/" + oldest.binary_key
    assert paths("/") == ["/findings/"+urgent.id, group, "/findings/"+early.id]
    assert paths("/?order=asc") == ["/findings/"+early.id, "/findings/"+urgent.id, group]
    assert paths("/?order=desc") == list(reversed(paths("/?order=asc")))
    assert paths("/?status=new&order=asc") == [
        "/findings/"+f.id for f in (oldest, early, urgent, latest)]
    assert paths("/?status=new&order=desc") == list(reversed(paths("/?status=new&order=asc")))
    assert paths("/?order=bad") == paths("/")


def test_last_item_on_page_and_same_timestamp_ties(browser, engine):
    with transaction(engine) as db:
        ids = sorted(add(db, f"{i}.exe", sha=f"{i+1:064x}").id for i in range(31))
    for url in ("/?order=asc", "/?status=new&order=asc"):
        first = browser.get(url)
        next_page = links(first, url + "&page=2")[0]
        last, = cards(browser.get(next_page))
        assert last.startswith("/findings/" + ids[-1]) and "inbox_page=2" in last
        assert [urlsplit(link).path for link in cards(first)] == ["/findings/"+i for i in ids[:-1]]
    action, = links(browser.get(last), "/findings/"+ids[-1]+"/state")
    result = post(browser, action, state="resolved")
    assert result.headers["location"] == next_page
    for url in (next_page, "/?order=asc&page=2"):
        page = browser.get(url)
        assert len(cards(page)) == 30 and "inbox_page=" not in cards(page)[0]
        assert 'value="asc" selected' in page.text


def test_family_pages_preserve_inbox_through_stale_approval_and_undo(browser, engine):
    with transaction(engine) as db:
        for i in range(30):
            add(db, f"earlier{i}.exe", sha=f"{i+1:064x}").last_seen = CLOCK-120
        for i in range(76):
            family = add(db, f"member{i}.exe")
    listing = "/?order=asc&page=2"
    review, = cards(browser.get(listing))
    page = browser.get(review)
    next_url, = [link for link in links(page, "/binary-reviews/"+family.binary_key+"?")
                 if "page" in parse_qs(urlsplit(link).query)]
    member_page = browser.get(next_url)
    member, = [link for link in links(member_page, "/findings/") if "/table" not in link]
    detail = browser.get(member)
    assert listing in links(detail, "/?") and review in links(detail, "/binary-reviews/")
    with transaction(engine) as db:
        add(db, "arrived.exe")
    action, = links(member_page, review.split("?")[0]+"/approve")
    stale = post(browser, action, token=re.search('name="token" value="(.*?)"', member_page.text)[1])
    assert "Nothing was approved" in stale.text and listing in links(stale, "/?")
    assert action in links(stale, "/binary-reviews/")
    result = post(browser, action, token=re.search('name="token" value="(.*?)"', stale.text)[1])
    assert result.headers["location"].startswith(listing + "&decision=")
    overview = browser.get(result.headers["location"])
    assert len(cards(overview)) == 30
    undo, = links(overview, "/binary-decisions/")
    assert post(browser, undo).headers["location"].startswith("/?order=asc&decision=")


def test_no_external_return_and_role_unchanged(browser, engine):
    with transaction(engine) as db:
        f = add(db)
        user = db.scalar(select(User))
        user.role = "viewer"
    path = f"/findings/{f.id}/state?return_to=//example.org&order=bad&status=no&inbox_page=-1"
    assert post(browser, path, state="resolved").status_code == 403
    with transaction(engine) as db:
        db.scalar(select(User)).role = "analyst"
    assert post(browser, path, state="resolved").headers["location"] == "/"
