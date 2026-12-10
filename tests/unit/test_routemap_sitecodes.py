"""The carrier site-code table: narrow on purpose.

The danger with reading location out of a hostname is over-reach. A three
letter string is not evidence: "lax" is inside "relaxed", and customer
hostnames are full of city-ish fragments that mean nothing. So most of this
file is about what must NOT match.

The table ships in the routemap-engine package; see routemap_engine/data/README.md
in that repository for how to add a carrier.
"""
import pathlib
import re

import pytest

from app.routemap import sitecodes

DATA = pathlib.Path(sitecodes.DATA_FILE)


# ---------- the table itself ----------

def test_the_table_ships_and_is_not_empty():
    assert DATA.exists(), f"{DATA} is missing; run tools/build_site_codes.py"
    assert sitecodes.count() > 50


def test_every_row_is_well_formed_and_cites_a_source():
    seen = set()
    for line in DATA.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        parts = line.split("\t")
        assert len(parts) == 7, f"malformed row: {line!r}"
        carrier, code, city, cc, lat, lon, source_ref = parts
        assert carrier in sitecodes.CARRIERS, f"row for unknown carrier {carrier!r}"
        # The engine's own gate in sitecodes.lookup(): a lowercase letter, then
        # one to five lowercase letters or digits. Digits arrived with OVHcloud's
        # metro codes in engine 0.7.0 (bom1, fra1, lon1, sin1, ...).
        assert re.fullmatch(r"[a-z][a-z0-9]{1,5}", code), f"implausible site code {code!r}"
        assert city.strip(), f"row {code!r} has no city"
        assert re.fullmatch(r"[A-Z]{2}", cc), f"row {code!r} has no country code"
        assert -90 <= float(lat) <= 90 and -180 <= float(lon) <= 180
        assert source_ref.strip(), f"row {code!r} cites no source"
        assert (carrier, code) not in seen, f"duplicate row for {carrier}/{code}"
        seen.add((carrier, code))


def _rows():
    for line in DATA.read_text(encoding="utf-8").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        carrier, code, city, cc, *_ = line.split("\t")
        yield carrier, code, city, cc


def test_every_row_is_reachable_through_lookup():
    """A row the engine's own lookup() can never return is dead data, and a
    format check written here by hand can drift from the engine either way (in
    v3.40.3 it rejected the OVHcloud codes the engine had shipped since 0.7.0).
    So each row is asked for through lookup(), with a hostname in its carrier's
    own shape: the row's code as the first part of the router label, under the
    carrier's first backbone zone."""
    unreachable = []
    for carrier, code, city, cc in _rows():
        spec = sitecodes.CARRIERS[carrier]
        label = f"{code}-x1"
        assert spec["code_of"](label) == code, f"{carrier} does not read {code!r} from {label!r}"
        hostname = f"be1.{label}{spec['suffixes'][0]}"
        record = sitecodes.lookup(hostname)
        if record is None or record["code"] != code or city not in record["place"]:
            unreachable.append((carrier, code, hostname, record))
    assert not unreachable, f"rows lookup() cannot return: {unreachable}"


def test_the_header_names_the_source_of_every_source_ref():
    header = "\n".join(l for l in DATA.read_text(encoding="utf-8").splitlines()
                       if l.startswith("#"))
    refs = {line.split("\t")[6] for line in DATA.read_text(encoding="utf-8").splitlines()
            if not line.startswith("#") and line.strip()}
    for ref in refs:
        assert ref in header, (
            f"rows cite source_ref {ref!r} but the file header does not say "
            f"where that came from. Every claim in this table has to be traceable.")


def test_a_carrier_in_the_table_is_declared_in_the_module():
    """The data file and the matching rules cannot drift apart."""
    carriers = {line.split("\t")[0] for line in DATA.read_text(encoding="utf-8").splitlines()
                if not line.startswith("#") and line.strip()}
    assert carriers <= set(sitecodes.CARRIERS)
    for carrier, spec in sitecodes.CARRIERS.items():
        assert spec["suffixes"], f"{carrier} declares no backbone zone"


# ---------- what must resolve ----------

@pytest.mark.parametrize("hostname,city", [
    ("hnk-b4-link.ip.twelve99.net", "Hong Kong"),
    ("hnk-b3-link.ip.twelve99.net", "Hong Kong"),
    ("sng-b6-link.ip.twelve99.net", "Singapore"),
    ("mei-b6-link.ip.twelve99.net", "Marseille"),
    ("prs-bb2-link.ip.twelve99.net", "Paris"),
    ("ffm-bb2-link.ip.twelve99.net", "Frankfurt"),
    ("ffm-b16-link.ip.twelve99.net", "Frankfurt"),
])
def test_arelion_backbone_hostnames_resolve(hostname, city):
    """The five legs CAIDA Hoiho's 2024-08 ruleset cannot place."""
    record = sitecodes.lookup(hostname)
    assert record is not None, f"{hostname} did not resolve"
    assert city in record["place"]
    assert record["source_ref"], "the match does not say where the claim came from"


def test_case_and_trailing_dot_do_not_matter():
    assert sitecodes.lookup("HNK-B4-Link.IP.Twelve99.NET.") is not None


# ---------- what must NOT resolve ----------

@pytest.mark.parametrize("hostname", [
    # Customer interconnect: named for the customer, not the site. Reading
    # "plusline" as a site code is the exact over-reach this table avoids.
    "plusline-ic-323934.ip.twelve99-cust.net",
    "man-ic-123456.ip.twelve99-cust.net",
    # Other carriers: their naming scheme is not Arelion's.
    "if-bundle-2-2.qcore2.sqn-sanjose.as6453.net",
    "te2-2.c301.f.de.plusline.net",
    "edge-46.isp.example.net",
    # A city-ish fragment in an unrelated zone proves nothing.
    "lax-something.example.com",
    "hnk-b4-link.example.com",
    # "relaxed" contains "lax". It is not a site code.
    "relaxed.ip.twelve99.net",
    # Not a code at all.
    "www.twelve99.net",
    "",
])
def test_these_must_never_be_read_as_a_site_code(hostname):
    assert sitecodes.lookup(hostname) is None, (
        f"{hostname!r} was read as a site code; the table is over-reaching")


def test_an_ambiguous_code_is_absent_rather_than_guessed():
    """Arelion uses 'ewr' for both New York City and Piscataway facilities.

    The generator drops a code that maps to two cities instead of picking one.
    """
    assert ("arelion", "ewr") not in sitecodes.table()
    assert sitecodes.lookup("ewr-b13-link.ip.twelve99.net") is None
