"""Browser pivots only. Never use the management API origin or its credentials."""
import re
from urllib.parse import urlencode

from sqlalchemy import func, select

from .binary_review import OPEN
from .db import Finding, Source, State
from .normalize import GUID
from .splunk import validate_url

PREFIX = "splunk_web:"
HASH = r"[a-fA-F0-9]{64}"


def validate_base(value):
    if not value:
        return ""
    match = re.fullmatch(
        r"(https://(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[0-9]{1,5})?)"
        r"((?:/[a-zA-Z0-9_~-][a-zA-Z0-9_.~-]*)*)/?", value.strip())
    if not match or len(value) > 512:
        raise ValueError("Use an HTTPS Splunk Web base URL, optionally with a proxy path.")
    return validate_url(match[1]) + match[2]


def settings(db):
    return {key[len(PREFIX):]: url for key, url in db.execute(
        select(State.key, State.value).where(State.key.startswith(PREFIX, autoescape=True)))}


def destinations(db):
    """Index by namespace and exact index. Older pointers must resolve uniquely,
    even when only one of several possible sources has a Web address.
    """
    urls = settings(db)
    result = {}
    if not any(urls.values()):
        return result
    for sid, namespace, indexes in db.execute(
            select(Source.id, Source.namespace, Source.config["indexes"].as_string())
            .where(Source.kind == "splunk", Source.namespace != "demo")):
        for index in (indexes or "").split(","):
            if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,100}", index):
                result.setdefault((namespace, index), {})[sid] = urls.get(sid)
    return result


def _base(links, namespace, index, source_id):
    if not isinstance(index, str):
        return None
    candidates = links.get((namespace, index), {})
    if source_id is None and len(candidates) == 1:
        return next(iter(candidates.values()))
    if isinstance(source_id, str) and source_id:
        return candidates.get(source_id)


def _url(base, index, term, first, last):
    # Raw terms work for WEF XML and flattened JSON even when host is a forwarder.
    params = urlencode(dict(q=f'search index="{index}" "{term}"',
                            earliest=max(0, int(first)-120), latest=int(last)+121))
    return base + "/en-US/app/search/search?" + params


def event_links(links, rows):
    result = {}
    for finding, host in rows:
        pointer = finding.evidence.get("source") or {}
        process = finding.evidence.get("process") or {}
        if not isinstance(pointer, dict) or not isinstance(process, dict):
            continue
        index = pointer.get("index")
        base = _base(links, host.namespace, index, pointer.get("source_id"))
        if not base:
            continue
        term = str(process.get("guid", "")).lower()
        if not re.fullmatch(GUID, term):
            term = str(process.get("sha256", ""))
            if not re.fullmatch(HASH, term) or term == "0"*64:
                continue
        stamp = pointer.get("event_time", process.get("event_time", finding.first_seen))
        if type(stamp) in (int, float) and 0 < stamp < 10**11:
            result[finding.id] = _url(base, index, term, stamp, stamp)
    return result


def binary_searches(db, links, report):
    """One bounded hash search per destination and index across all pages."""
    scope = report["scope"]
    if not links or not scope:
        return []
    source = Finding.evidence["source"]
    query = (select(source["index"].as_string().label("idx"),
                    source["source_id"].as_string().label("source_id"),
                    func.min(Finding.first_seen).label("first_seen"),
                    func.max(Finding.last_seen).label("last_seen"))
             .where(Finding.binary_key == report["key"]).group_by("idx", "source_id"))
    if report["size"]:
        query = query.where(Finding.state.in_(OPEN))
    windows = {}
    for row in db.execute(query):
        base = _base(links, scope["namespace"], row.idx, row.source_id)
        if base:
            key = base, row.idx
            first, last = windows.get(key, (row.first_seen, row.last_seen))
            windows[key] = min(first, row.first_seen), max(last, row.last_seen)
    return [(index, _url(base, index, scope["sha256"], first, last))
            for (base, index), (first, last) in sorted(windows.items())]
