"""Logic versions for the cached IP Reputation and Domain Intel results (v3.40.3).

Each number is part of its cache key ("v<N>|<ip>", "v<N>|<domain>"), so a release
that changes what a lookup returns never serves a row written by the old code:
the old rows simply stop matching, and the 15-minute sweep deletes them.

Bump the number whenever a change can alter a cached result. The guard is
tests/unit/test_cache_logic_versions.py: it hashes the files listed there for
each cache and fails when they change without a bump. After a bump, record the
new hash with

    python -m tests.unit.test_cache_logic_versions --refresh

This file is deliberately outside the hashed sets, so bumping a number does not
itself change a hash. The Counterparty Check has its own number,
COUNTERPARTY_LOGIC_VERSION in app/counterparty/__init__.py, guarded the same way.

History
  IP_INTEL_LOGIC_VERSION      1  v3.40.3 (first versioned key; rows from 3.40.2
                                 and earlier carry no prefix and are never read)
  DOMAIN_INTEL_LOGIC_VERSION  1  v3.40.3 (same)
  IP_INTEL_LOGIC_VERSION      2  v3.42.1 (RIPEstat requests carry sourceapp;
                                 the result is unchanged, the guard asks for a
                                 bump on any change to the files it hashes)
  DOMAIN_INTEL_LOGIC_VERSION  2  v3.42.1 (same)
  IP_INTEL_LOGIC_VERSION      3  v3.42.2 (the ASN lookup treats a missing cache
                                 connection as no cache; IP Reputation always
                                 passes one, so its result is unchanged)
"""

IP_INTEL_LOGIC_VERSION = 3
DOMAIN_INTEL_LOGIC_VERSION = 2
