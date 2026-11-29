"""Counterparty Check HTTP API (v3.40.0).

POST /api/counterparty/check  {"input": "<email, domain or URL>", "refresh": false}

Order matters and is the privacy rule:
  1. parse_input() drops the local part of an email address first.
  2. A consumer mailbox provider is answered at once: no lookup, no network call,
     no rate-limit count.
  3. A cached result for the domain (24 hours) is served without a lookup.
  4. Otherwise the per-IP daily limit applies, then the check runs.
Refresh (any card's Refresh control) re-runs the whole check, bypassing the cache,
and counts against the limit like every other Refresh in the app.

Nothing here logs, caches or returns the local part. Logs carry a salted tag of
the domain only. No em dashes in this module or any string it emits.
"""
from __future__ import annotations

import asyncio
import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from slowapi import Limiter

from app import config
from app.counterparty import inputs
from app.counterparty import verdict as V
from app.counterparty.engine import check
from app.counterparty.sources import LiveSources
from app.utils import cache, fehash, rate_limit
from app.utils.client_ip import get_client_ip, get_client_ip_key
from app.utils.logsafe import tag

log = logging.getLogger("falconeye.counterparty")
router = APIRouter(prefix="/api/counterparty", tags=["counterparty"])
limiter = Limiter(key_func=get_client_ip_key)

_CACHE_TABLE = "counterparty_cache"
_RL_TABLE = "counterparty_rate_limit"
# Bounds concurrent checks per worker: one check fans out to dozens of requests.
_RUNNING = asyncio.Semaphore(3)

# Routers create their own tables (new-tab resilience rule): a fresh DB works.
cache.init_table(_CACHE_TABLE, key_col="domain_hash")
rate_limit.init_table(_RL_TABLE)


class CheckReq(BaseModel):
    input: str
    refresh: bool = False


def consumer_response(domain: str, provider: str) -> dict:
    return {
        "domain": domain, "verdict": V.CONSUMER, "provider": provider, "lookups": 0,
        "sentences": [{"text": f"This is a personal mailbox at {provider}. There is no "
                               "organisation domain to check.", "card": None}],
        "note": ("No lookup was made and nothing was sent anywhere. Anyone can open a mailbox "
                 "at a free provider under any name, so ask the counterparty for an address on "
                 "their own domain, or verify them through a channel you already trust."),
    }


def cache_key(domain: str) -> str:
    """The keyed HMAC of the domain, with the logic version inside it (v3.40.2)."""
    from app.counterparty import COUNTERPARTY_LOGIC_VERSION
    return fehash.hmac_value(f"v{COUNTERPARTY_LOGIC_VERSION}|{domain}")


def sweep_expired() -> int:
    """Delete cached results older than COUNTERPARTY_CACHE_HOURS (the 15-minute sweep)."""
    import sqlite3
    conn = sqlite3.connect(cache.DB_PATH)
    try:
        cur = conn.execute(f"DELETE FROM {_CACHE_TABLE} WHERE fetched_at <= datetime('now', ?)",
                           (f"-{config.COUNTERPARTY_CACHE_HOURS} hours",))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


async def run(raw_input: str, ip: str, refresh: bool = False) -> tuple[int, dict]:
    """The whole request path, shared by the route and the MCP route."""
    parsed = inputs.parse_input(raw_input)
    if parsed.get("error"):
        return 400, {"detail": parsed["error"]}
    domain = parsed["domain"]
    if parsed.get("consumer"):
        return 200, consumer_response(domain, parsed["provider"])

    key = cache_key(domain)
    if not refresh:
        hit = cache.get(_CACHE_TABLE, key, config.COUNTERPARTY_CACHE_HOURS, key_col="domain_hash")
        if hit:
            hit["input_kind"] = parsed["kind"]
            return 200, hit

    allowed, used = rate_limit.check(_RL_TABLE, ip, config.COUNTERPARTY_PER_DAY)
    if not allowed:
        return 429, {"detail": (f"You have used {used} of {config.COUNTERPARTY_PER_DAY} "
                                "Counterparty Checks in the last 24 hours. A domain checked in "
                                "the last 24 hours still opens from cache. The limit is a "
                                "rolling 24 hours.")}
    rate_limit.record(_RL_TABLE, ip)

    sources = LiveSources()
    try:
        async with _RUNNING:
            result = await check(domain, sources)
    except Exception:  # noqa: BLE001
        log.exception("counterparty check failed for %s", tag(domain))
        return 502, {"detail": "The check could not be completed. Try again later."}
    finally:
        await sources.aclose()
    cache.set(_CACHE_TABLE, key, result, key_col="domain_hash")
    result["cache_hit"] = False
    result["input_kind"] = parsed["kind"]
    result["remaining_today"] = max(0, config.COUNTERPARTY_PER_DAY - used - 1)
    log.info("counterparty %s verdict=%s responded=%s/%s", tag(domain), result["verdict"],
             result["responded"], result["queried"])
    return 200, result


@router.post("/check")
@limiter.limit("10/minute")
async def counterparty_check(request: Request, payload: CheckReq):
    if not config.COUNTERPARTY_ENABLED:
        return JSONResponse({"detail": "Counterparty Check is not enabled on this server."},
                            status_code=503)
    status, body = await run(payload.input, get_client_ip(request), payload.refresh)
    return JSONResponse(body, status_code=status)
