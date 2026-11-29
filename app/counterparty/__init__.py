"""Counterparty Check (v3.40.0).

Answers one question about an organisation: is the domain behind an email
address or website consistent with what it claims? It checks organisations,
never people. The local part of an email address is dropped by parse_input()
before anything else runs, and nothing in this package ever sees it.

Modules:
    inputs     parse and normalise the user's input, consumer-mailbox refusal
    identity   identity strings from HTML (regex and schema.org JSON-LD), pure
    verdict    the deterministic verdict and its thresholds, pure
    sources    every outbound call, behind one interface so tests replay fixtures
    engine     runs the sources, assembles the cards, applies the verdict

No em dashes in this package or any string it emits.
"""

# v3.40.2: part of the result cache key. Bump it in the same commit as any
# change to verdict, identity or archive logic (anything under this package
# that changes what a check returns), so a cached result from the old logic is
# never served after an upgrade. Old rows stop matching at once and the sweep
# deletes them once they are past COUNTERPARTY_CACHE_HOURS.
# tests/counterparty/test_logic_version.py fails when the logic files change
# and this number does not. History: 1 = v3.40.0, 2 = v3.40.1, 3 = v3.40.2.
COUNTERPARTY_LOGIC_VERSION = 3
