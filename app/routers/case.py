"""Case File HTTP API (v3.40.0). Cases are never stored on the server.

POST /api/case/timestamp   {"manifest_sha256": "<64 hex>"}
    Sends only that hash to TSA_URL as an RFC 3161 request, verifies the token
    (imprint, nonce, signature, chain, validity) and returns it base64-encoded.
    A token that does not verify is never returned. 20 per IP per day.
POST /api/case/verify-token  {"tsr_base64": ..., "manifest_sha256": ...}
    Verifies an imported case's token (signature, chain, imprint). Stores nothing.
GET  /api/case/tsa-certs   the CA and TSA certificates the server verifies
    against, which the browser puts into every exported .fecase.
POST /api/case/summary     {"pins": [{"id": "P1", "tab": ..., "query": ..., "data": ...}]}
    Optional (LLM_CASE_SUMMARY_ENABLED, default false). Pin contents go to the
    model once and are not stored or logged. 10 per IP per day.

No em dashes in this module or any string it emits.
"""
from __future__ import annotations

import base64
import json
import logging
import re

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from slowapi import Limiter

from app import config
from app.config import OPERATOR_CONTACT_UA
from app.case import summary, tsa, tsa_gate
from app.utils import rate_limit
from app.utils.client_ip import get_client_ip, get_client_ip_key
from app.utils.safe_fetch import safe_fetch
from app.version import VERSION

log = logging.getLogger("falconeye.case")
router = APIRouter(prefix="/api/case", tags=["case"])
limiter = Limiter(key_func=get_client_ip_key)

_TS_RL = "case_timestamp_rate_limit"
_SUM_RL = "case_summary_rate_limit"
rate_limit.init_table(_TS_RL)
rate_limit.init_table(_SUM_RL)

_UA = f"FalconEye/{VERSION} ({OPERATOR_CONTACT_UA}; case timestamp)"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
TSR_MAX_BYTES = 64_000
SUMMARY_MAX_BODY = 3_000_000


class TimestampReq(BaseModel):
    manifest_sha256: str


@router.get("/tsa-certs")
async def tsa_certs():
    return tsa.certificates()


@router.post("/timestamp")
@limiter.limit("6/minute")
async def timestamp(request: Request, payload: TimestampReq):
    if not config.CASE_TIMESTAMP_ENABLED:
        return JSONResponse({"detail": "Time-stamping is not enabled on this server."},
                            status_code=503)
    if not config.TSA_URL:
        return JSONResponse({"detail": "No time-stamp authority is configured (TSA_URL)."},
                            status_code=503)
    h = (payload.manifest_sha256 or "").strip().lower()
    if not _HEX64.match(h):
        return JSONResponse({"detail": "Send the manifest's SHA-256 as 64 hexadecimal characters."},
                            status_code=400)
    ip = get_client_ip(request)
    allowed, used = rate_limit.check(_TS_RL, ip, config.CASE_TIMESTAMP_PER_DAY)
    if not allowed:
        return JSONResponse({"detail": f"You have used {used} of {config.CASE_TIMESTAMP_PER_DAY} "
                                       "time-stamps in the last 24 hours."}, status_code=429)
    digest = bytes.fromhex(h)
    der_req, nonce = tsa.build_request(digest)
    try:
        await tsa_gate.wait()
    except tsa_gate.GateBusy:
        return JSONResponse({"detail": "The time-stamp authority queue is busy. Try again in a "
                                       "minute."}, status_code=503)
    rate_limit.record(_TS_RL, ip)
    try:
        r = await safe_fetch(config.TSA_URL, method="POST", content=der_req,
                             headers={"Content-Type": "application/timestamp-query",
                                      "User-Agent": _UA},
                             timeout=20.0, allow_redirects=False, max_redirects=0,
                             max_bytes=TSR_MAX_BYTES)
    except Exception as exc:  # noqa: BLE001
        log.info("TSA request failed: %s", type(exc).__name__)
        return JSONResponse({"detail": "The time-stamp authority did not answer. The case is "
                                       "unchanged and has no token. Try again later."},
                            status_code=502)
    if r.get("status") != 200:
        return JSONResponse({"detail": f"The time-stamp authority answered HTTP {r.get('status')}. "
                                       "The case is unchanged and has no token."}, status_code=502)
    der = r.get("content") or b""
    try:
        details = tsa.verify_response(der, digest, nonce)
    except tsa.TsaError as exc:
        log.warning("TSA token rejected: %s", exc)
        return JSONResponse({"detail": f"The token did not verify: {exc} No token was kept."},
                            status_code=502)
    return {"tsr_base64": base64.b64encode(der).decode("ascii"),
            "tsq_base64": base64.b64encode(der_req).decode("ascii"),
            "manifest_sha256": h, "tsa_url": config.TSA_URL, **details}


class VerifyReq(BaseModel):
    tsr_base64: str
    manifest_sha256: str


@router.post("/verify-token")
@limiter.limit("20/minute")
async def verify_token(request: Request, payload: VerifyReq):
    """Verify an imported case's token against its manifest hash. Only the token
    and the hash are sent; nothing is stored or forwarded. No nonce check here:
    the original request's nonce is not part of an export's trust chain."""
    h = (payload.manifest_sha256 or "").strip().lower()
    if not _HEX64.match(h):
        return JSONResponse({"detail": "The manifest hash must be 64 hexadecimal characters."},
                            status_code=400)
    try:
        der = base64.b64decode(payload.tsr_base64 or "", validate=True)
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "The token is not valid base64."}, status_code=400)
    if not der or len(der) > TSR_MAX_BYTES:
        return JSONResponse({"detail": "The token is empty or too large."}, status_code=400)
    try:
        return tsa.verify_response(der, bytes.fromhex(h), None)
    except tsa.TsaError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=422)
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "The token could not be read."}, status_code=422)


@router.post("/summary")
@limiter.limit("4/minute")
async def case_summary(request: Request):
    if not config.LLM_CASE_SUMMARY_ENABLED:
        return JSONResponse({"detail": "The case summary is switched off on this server."},
                            status_code=503)
    raw = await request.body()
    if len(raw) > SUMMARY_MAX_BODY:
        return JSONResponse({"detail": "The pins are too large to summarise (3 MB at most)."},
                            status_code=413)
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        return JSONResponse({"detail": "Send JSON."}, status_code=400)
    pins = body.get("pins") if isinstance(body, dict) else None
    if not isinstance(pins, list) or not pins:
        return JSONResponse({"detail": "Send at least one pin."}, status_code=400)
    clean = []
    for p in pins[: summary.MAX_PINS]:
        if not isinstance(p, dict) or not summary.valid_pin_id(p.get("id")):
            return JSONResponse({"detail": "Every pin needs an id like P1."}, status_code=400)
        clean.append({"id": p["id"], "tab": str(p.get("tab", ""))[:60],
                      "query": str(p.get("query", ""))[:2000], "data": p.get("data")})
    ip = get_client_ip(request)
    allowed, used = rate_limit.check(_SUM_RL, ip, config.LLM_CASE_SUMMARY_PER_DAY)
    if not allowed:
        return JSONResponse({"detail": f"You have used {used} of {config.LLM_CASE_SUMMARY_PER_DAY} "
                                       "summaries in the last 24 hours."}, status_code=429)
    rate_limit.record(_SUM_RL, ip)
    result = await summary.summarise(clean)
    if result.get("error"):
        return JSONResponse({"detail": result["error"]}, status_code=502)
    return result
