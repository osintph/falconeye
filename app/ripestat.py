"""
The one place FalconEye builds a RIPEstat Data API request (v3.42.1).

RIPE NCC (ticket answered 11 Dec 2026) asked for one ``sourceapp`` value per
project; FalconEye's is ``falconeye``. The Data API documentation
(https://stat.ripe.net/docs/data_api) makes ``sourceapp`` optional and allows
letters, digits, hyphens and underscores only.

Every caller builds its URL with :func:`url` and its query with
:func:`params`, so the identifier cannot be left off a new call site:
tests/unit/test_ripestat_sourceapp.py fails when any module other than this
one spells out a RIPEstat data URL, and records every request each tool sends
to check that it carries ``sourceapp=falconeye``.

The identifier names the project, never the visitor: no visitor address,
cookie or account goes to RIPEstat beyond the resource being looked up.
"""
from __future__ import annotations

import re

SOURCEAPP = "falconeye"
BASE = "https://stat.ripe.net/data"

# The Data API's own rule for the value; checked at import so a typo here
# fails every test rather than every request.
assert re.fullmatch(r"[A-Za-z0-9_-]+", SOURCEAPP)


def url(endpoint: str) -> str:
    """The data call URL, for example ``url("network-info")``."""
    if not re.fullmatch(r"[a-z0-9-]+", endpoint):
        raise ValueError(f"not a RIPEstat data call: {endpoint!r}")
    return f"{BASE}/{endpoint}/data.json"


def params(resource: str, **extra) -> dict:
    """The query for one call: the resource, any extra parameters, and sourceapp."""
    return {"resource": resource, **extra, "sourceapp": SOURCEAPP}
