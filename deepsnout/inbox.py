"""Tab-local investigation navigation. Only carry recognized inbox fields."""
from dataclasses import dataclass, replace
from urllib.parse import urlencode

STATES = ("open", "promoted", "held", "pending", "discovery", "delayed", "archived",
          "new", "investigating", "malicious", "resolved", "expected", "all")
PAGE_SIZE = 30


def page_for(page, total):
    return min(max(1, page), max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE))


def card_order(order, timestamp, identifier, *priority):
    """Sort all matching cards before paging. A stable ID breaks timestamp ties."""
    if order == "asc":
        return timestamp.asc(), identifier
    if order == "desc":
        return timestamp.desc(), identifier
    return (*priority, timestamp.desc(), identifier)


@dataclass(frozen=True)
class InboxView:
    status: str = "open"
    q: str = ""
    order: str = "priority"
    page: int = 1

    @classmethod
    def read(cls, params, *, listing=False):
        # The family review has its own independent page number.
        raw = params.get("page" if listing else "inbox_page", "1")
        page = int(raw) if len(raw) <= 9 and raw.isascii() and raw.isdecimal() else 1
        status, order = params.get("status"), params.get("order")
        return cls(status if status in STATES else "open", params.get("q", "")[:100],
                   order if order in ("asc", "desc") else "priority", max(1, page))

    def clamp(self, total):
        return replace(self, page=page_for(self.page, total))

    def _query(self, page_key, **extra):
        fields = {}
        if self.status != "open":
            fields["status"] = self.status
        if self.q:
            fields["q"] = self.q
        if self.order != "priority":
            fields["order"] = self.order
        if self.page > 1:
            fields[page_key] = self.page
        fields.update((key, value) for key, value in extra.items() if value is not None)
        return "?" + urlencode(fields) if fields else ""

    def url(self, *, page=None, status=None, decision=None):
        target = self
        if status is not None:
            target = replace(self, status=status, page=1)
        elif page is not None:
            target = replace(self, page=page)
        return "/" + target._query("page", decision=decision)

    def review_query(self, member_page=None):
        return self._query("inbox_page", page=member_page)
