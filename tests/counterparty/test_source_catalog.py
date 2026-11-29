"""v3.40.1 item 3: the Counterparty source catalog lists exactly what the code calls.

The catalog (app/ip_sources/catalog.py COUNTERPARTY_SOURCES) renders the tab
intro, the privacy banner and the privacy policy. A source listed there that the
code never calls is a false statement to the visitor (v3.40.0 nearly shipped
urlscan.io that way), and a source the code calls that is not listed is an
undisclosed third party. Both directions are checked, by replaying a recorded
check through a spy that notes every source method used.
"""
import asyncio
from datetime import datetime, timezone

from app.counterparty import sources as S
from app.counterparty.engine import check
from app.ip_sources import catalog

from .conftest import load_fixture

# Catalog key -> the source methods that reach that upstream.
CALLS = {
    "rdap": {"rdap"},
    "dns": {"dns", "mail_auth"},
    "wayback": {"cdx_summary", "cdx_listing", "snapshot"},
    "microsoft": {"oidc"},
    "website": {"fetch"},
    "ripestat": {"network"},
    "candidates": {"resolve"},
}
# Local computation, no upstream: dnstwist permutations run in process.
LOCAL = {"permutations"}


def _called_methods(domain):
    fx = load_fixture(domain)
    called = set()

    class Spy(S.FixtureSources):
        def __getattr__(self, name):
            fn = super().__getattr__(name)

            async def wrapped(*a, **k):
                called.add(name)
                return await fn(*a, **k)
            return wrapped

    now = datetime.strptime(fx["recorded_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    asyncio.run(check(domain, Spy(fx["tape"]), now=now))
    return called


def test_every_catalog_source_maps_to_code():
    keys = [s["key"] for s in catalog.COUNTERPARTY_SOURCES]
    unknown = [k for k in keys if k not in CALLS]
    assert not unknown, f"catalog lists sources the code has no call for: {unknown}"


def test_every_mapped_method_exists_on_the_live_sources():
    for key, methods in CALLS.items():
        for m in methods:
            assert hasattr(S.LiveSources, m), f"{key}: LiveSources.{m} does not exist"


def test_every_catalog_source_is_called_in_a_real_check():
    called = _called_methods("horsies.net")  # Microsoft 365, live site, archive answered
    for s in catalog.COUNTERPARTY_SOURCES:
        assert CALLS[s["key"]] & called, f"catalog lists {s['key']} but the check never called it"


def test_every_called_source_is_disclosed_in_the_catalog():
    disclosed = set().union(*(CALLS[s["key"]] for s in catalog.COUNTERPARTY_SOURCES))
    for name in S._METHODS:
        assert name in disclosed or name in LOCAL, f"LiveSources.{name} is called but not in the catalog"


def test_urlscan_is_not_a_counterparty_source():
    assert not any("urlscan" in (s["label"] if isinstance(s["label"], str) else "") for s in catalog.COUNTERPARTY_SOURCES)
    assert "urlscan" not in catalog.counterparty_labels().lower()
    assert not any("urlscan" in m for m in S._METHODS)
    assert not hasattr(S.LiveSources, "urlscan_search")
