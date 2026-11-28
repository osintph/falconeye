"""Input handling: the local part of an email address never survives parsing."""
import pytest

from app.counterparty.inputs import parse_input


@pytest.mark.parametrize("raw,domain,kind", [
    ("accounts@horsies.net", "horsies.net", "email"),
    ("  Billing.Dept+x@Mail.Supplier.com.ph ", "supplier.com.ph", "email"),
    ("mailto:ap@horsies.net", "horsies.net", "email"),
    ("horsies.net", "horsies.net", "domain"),
    ("www.horsies.net", "horsies.net", "domain"),
    ("https://shop.horsies.net/path?q=1", "horsies.net", "url"),
    ("odd\"local@part@horsies.net", "horsies.net", "email"),
])
def test_normalises_to_the_registrable_domain(raw, domain, kind):
    r = parse_input(raw)
    assert r["domain"] == domain and r["kind"] == kind and not r["consumer"]


@pytest.mark.parametrize("raw", ["secret.person@horsies.net", "juan.dela.cruz@gmail.com"])
def test_the_local_part_is_never_returned(raw):
    local = raw.split("@")[0]
    assert local not in repr(parse_input(raw))


@pytest.mark.parametrize("raw,provider", [
    ("gmail.com", "Gmail"), ("someone@gmail.com", "Gmail"), ("x@outlook.com", "Outlook.com"),
    ("x@yahoo.com", "Yahoo Mail"), ("x@proton.me", "Proton Mail"),
])
def test_consumer_mailbox_providers(raw, provider):
    r = parse_input(raw)
    assert r["consumer"] is True and r["provider"] == provider


@pytest.mark.parametrize("raw", ["", "   ", "com.ph", "x@com", "8.8.8.8", "not a domain", "github.io"])
def test_refused_inputs(raw):
    assert "error" in parse_input(raw)


def test_a_shared_platform_subdomain_is_refused():
    r = parse_input("acme.github.io")
    assert "shared platform" in r["error"]
