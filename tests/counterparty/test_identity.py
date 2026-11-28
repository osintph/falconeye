"""Identity string extraction and the collision comparison. Pure."""
from app.counterparty import identity as I
from app.counterparty.engine import compare_identities

PAGE = """<html><head><title>Acme Widgets</title>
<meta property="og:site_name" content="Acme Widgets">
<script type="application/ld+json">{"@context":"https://schema.org","@type":"LocalBusiness",
"name":"Acme Widgets Inc.","telephone":"+63-917-123-4567",
"address":{"@type":"PostalAddress","streetAddress":"12 Rizal Street","addressLocality":"Quezon City"}}</script>
</head><body><p>Call us: 0917 123 4567 or (02) 8275 9065</p><p>Order 2466 7921</p>
<p>PCAB License No. 38469</p><p>&copy; 2024 Acme Widgets Inc. All rights reserved</p>
<a href="tel:+63 2 8275 9065">call</a><p>sales@acme.ph and someone@gmail.com</p>
<a href="/contact-us">Contact</a><a href="https://elsewhere.com/contact">x</a></body></html>"""


def items(html=PAGE, url="https://acme.ph/", domain="acme.ph"):
    return {(i["type"], i["norm"]) for i in I.extract(html, url, domain)}


def test_extracts_each_identifier_type_with_its_source():
    got = I.extract(PAGE, "https://acme.ph/", "acme.ph")
    kinds = {i["type"] for i in got}
    assert {"legal_name", "phone", "address", "licence", "email"} <= kinds
    assert all(i["source"] == "https://acme.ph/" for i in got)


def test_phone_numbers_normalise_to_one_form():
    got = items()
    assert ("phone", "+639171234567") in got and ("phone", "+63282759065") in got


def test_a_bare_digit_run_is_not_a_phone():
    assert not any(n.endswith("24667921") for k, n in items() if k == "phone")


def test_emails_only_on_the_sites_own_domain():
    emails = {n for k, n in items() if k == "email"}
    assert emails == {"sales@acme.ph"}


def test_licence_numbers_compare_on_the_number_alone():
    a = I.extract("<p>PCAB License No. 38469</p>", "u", "a.com")
    b = I.extract("<p>PCAB 38469</p>", "u", "b.com")
    assert compare_identities(a, b)[0]["type"] == "licence"


def test_contact_links_stay_on_the_domain():
    links = I.contact_links(PAGE, "https://acme.ph/", "acme.ph")
    assert links == ["https://acme.ph/contact-us"]


def test_collision_needs_exact_matches_on_identifier_types_only():
    mine = I.extract(PAGE, "https://acme.ph/", "acme.ph")
    other = I.extract("<p>Call 0917 123 4567</p><p>PCAB Lic. No. 38469</p>", "https://acme.net/", "acme.net")
    matched = compare_identities(mine, other)
    assert {m["type"] for m in matched} == {"phone", "licence"}


def test_shared_infrastructure_is_never_an_identifier():
    """Two sites on Cloudflare at the same registrar, built with the same site
    builder: the only shared strings are infrastructure, so nothing matches."""
    a = I.extract("<p>Powered by Wix. &copy; 2024 Wix.com Ltd.</p><p>Hosted on Cloudflare</p>", "u", "a.com")
    b = I.extract("<p>&copy; 2025 Wix.com Ltd.</p><p>Cloudflare, Inc.</p>", "u", "b.com")
    assert compare_identities(a, b) == []


def test_site_identity_and_wayback_toolbar_strip():
    html = ("<title>Real Title</title><!-- BEGIN WAYBACK TOOLBAR INSERT --><p>Call 0917 000 1111</p>"
            "<!-- END WAYBACK TOOLBAR INSERT -->")
    assert I.site_identity(html)["title"] == "Real Title"
    assert not [i for i in I.extract(html, "u", "x.com") if i["type"] == "phone"]
