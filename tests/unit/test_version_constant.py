"""app/version.py and the release version literals must agree.

scripts/lib/common.sh reads the release version from the `version="x.y.z",` line
in app/main.py, so that literal stays. Code that needs the version at runtime
(the Hunt RDAP user agent, the MCP server, Case File pins) imports
app/version.py. This fails if the two ever differ.
"""
import pathlib
import re

from app.version import VERSION

REPO = pathlib.Path(__file__).resolve().parents[2]


def test_version_matches_every_bump_location():
    main = (REPO / "app" / "main.py").read_text()
    assert re.search(r'^    version="([0-9.]+)",$', main, re.M).group(1) == VERSION
    assert f'"version": "{VERSION}"' in main
    index = (REPO / "app" / "static" / "index.html").read_text()
    assert f'"softwareVersion": "{VERSION}"' in index
    for asset in ("style.css", "app.js", "casefile.js", "counterparty.js"):
        assert f"/static/{asset}?v={VERSION}" in index, asset
    assert f"Current version: **{VERSION}**" in (REPO / "README.md").read_text()


def test_hunt_rdap_user_agent_carries_the_version_and_contact():
    """Correction F: no hardcoded 3.38.27, and the operator contact token."""
    from app import config
    from app.hunt import rdap
    ua = rdap._UA["User-Agent"]
    assert ua == f"FalconEye-Hunt/{VERSION} ({config.OPERATOR_CONTACT_UA}; OSINT research)"
    assert "3.38.27" not in (REPO / "app" / "hunt" / "rdap.py").read_text()
