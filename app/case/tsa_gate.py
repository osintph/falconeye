"""One request per TSA_MIN_INTERVAL_SECONDS to the time-stamp authority, host-wide.

FreeTSA's usage policy allows "a maximum of one timestamping request per second
per IP address" (freetsa.org/freetsa.html, read 2026-11-29). gunicorn runs
several worker processes, so pacing inside one process would not hold the host
to that. This uses the SQLite gate in app/utils/host_gate.py, which hands out
slots one interval apart across every process. tests/unit/test_case_tsa_gate.py
runs it from several processes at once.
"""
from __future__ import annotations

from app import config
from app.utils import host_gate
from app.utils.host_gate import GateBlocked, GateBusy  # noqa: F401 - re-exported

NAME = "tsa"


def reserve(db_path: str | None = None, interval: float | None = None,
            now: float | None = None) -> float:
    interval = config.TSA_MIN_INTERVAL_SECONDS if interval is None else interval
    return host_gate.reserve(NAME, interval, db_path, now)


async def wait(db_path: str | None = None, interval: float | None = None) -> float:
    interval = config.TSA_MIN_INTERVAL_SECONDS if interval is None else interval
    return await host_gate.wait(NAME, interval, db_path)
