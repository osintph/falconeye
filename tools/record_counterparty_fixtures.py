"""Record Counterparty Check ground-truth fixtures from the live network.

Run once, on the server, from the repository root:

    python tools/record_counterparty_fixtures.py OUTDIR horsies.net osintph.info ...

For each domain it runs the real check through RecordingSources and writes
OUTDIR/<domain>.json.gz holding the recorded tape (every source answer), the
time of the check and the verdict the live run produced. The unit tests replay
the tape with FixtureSources and the recorded time, so they make no network
call and give the same answer every time. Re-record only on purpose: the tests
assert rules, and a re-recording changes the evidence they run on.

Only domains go in. No email address, local part or personal data is recorded.
No em dashes in this file.
"""
from __future__ import annotations

import asyncio
import gzip
import json
import pathlib
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app.counterparty.engine import check  # noqa: E402
from app.counterparty.sources import LiveSources, RecordingSources  # noqa: E402


async def record(domain: str, outdir: pathlib.Path) -> None:
    live = LiveSources()
    rec = RecordingSources(live)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    started = time.time()
    try:
        result = await check(domain, rec, now=now)
    finally:
        await live.aclose()
    payload = {"domain": domain, "recorded_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
               "seconds": round(time.time() - started, 1),
               "live_verdict": result["verdict"], "live_responded": [result["responded"], result["queried"]],
               "tape": rec.tape}
    path = outdir / f"{domain}.json.gz"
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        json.dump(payload, fh, sort_keys=True)
    print(f"{domain}: {result['verdict']} {result['responded']}/{result['queried']} "
          f"in {payload['seconds']}s, {path.stat().st_size} bytes")


async def main(argv: list) -> None:
    outdir = pathlib.Path(argv[0])
    outdir.mkdir(parents=True, exist_ok=True)
    for d in argv[1:]:
        await record(d, outdir)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1:]))
