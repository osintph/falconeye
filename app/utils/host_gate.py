"""Space requests to one upstream across every worker process on the host.

gunicorn runs several workers, so a lock or a timestamp inside one process does
not pace the host: each worker would think it was alone. A gate is one SQLite
row per upstream name holding the next free slot and, optionally, a time before
which the upstream must not be called at all (after it refused us).

reserve() takes the row under BEGIN IMMEDIATE, a write lock every process
honours, claims max(now, next_slot), moves next_slot one interval on and
commits. Slots are therefore handed out strictly one interval apart whichever
process asks. Used by the Case File time-stamp (app/case/tsa_gate.py) and by
Counterparty Check's Wayback Machine requests. v3.40.0. No em dashes.
"""
from __future__ import annotations

import asyncio
import sqlite3
import time

from app import config

MAX_WAIT_SECONDS = 20.0


class GateBusy(Exception):
    """The queue for this upstream is longer than MAX_WAIT_SECONDS."""


class GateBlocked(Exception):
    """The upstream refused us recently; do not call it until the block ends."""


def _conn(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=30, isolation_level=None)
    conn.execute("CREATE TABLE IF NOT EXISTS host_gate (name TEXT PRIMARY KEY, "
                 "next_slot REAL NOT NULL DEFAULT 0, blocked_until REAL NOT NULL DEFAULT 0)")
    return conn


def reserve(name: str, interval: float, db_path: str | None = None,
            now: float | None = None) -> float:
    """Claim the next slot for *name*. Returns the epoch time to send at."""
    conn = _conn(db_path or config.DB_PATH)
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT next_slot, blocked_until FROM host_gate WHERE name = ?",
                           (name,)).fetchone()
        t = time.time() if now is None else now
        if row and row[1] > t:
            conn.execute("ROLLBACK")
            raise GateBlocked()
        slot = max(t, row[0] if row else 0.0)
        if slot - t > MAX_WAIT_SECONDS:
            conn.execute("ROLLBACK")
            raise GateBusy()
        conn.execute("INSERT INTO host_gate (name, next_slot) VALUES (?, ?) "
                     "ON CONFLICT(name) DO UPDATE SET next_slot = excluded.next_slot",
                     (name, slot + interval))
        conn.execute("COMMIT")
        return slot
    finally:
        conn.close()


def block(name: str, seconds: float, db_path: str | None = None) -> None:
    conn = _conn(db_path or config.DB_PATH)
    try:
        conn.execute("INSERT INTO host_gate (name, blocked_until) VALUES (?, ?) "
                     "ON CONFLICT(name) DO UPDATE SET blocked_until = excluded.blocked_until",
                     (name, time.time() + seconds))
    finally:
        conn.close()


async def wait(name: str, interval: float, db_path: str | None = None) -> float:
    loop = asyncio.get_running_loop()
    slot = await loop.run_in_executor(None, reserve, name, interval, db_path)
    delay = slot - time.time()
    if delay > 0:
        await asyncio.sleep(delay)
    return slot
