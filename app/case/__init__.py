"""Case File server side (v3.40.0).

Cases live only in the browser. The server holds no case, no pin and no
manifest. It does two things, both on request:

    tsa       build an RFC 3161 request for a manifest SHA-256, send it to TSA_URL,
              and verify the token (imprint, nonce, signature, chain) before
              returning it; never fake or return an unverified token
    tsa_gate  one request per TSA_MIN_INTERVAL_SECONDS across every worker on the
              host, through a SQLite gate
    summary   optional LLM summary of pins the user sends, every sentence checked
              against the pins it cites before it is returned

No em dashes in this package or any string it emits.
"""
