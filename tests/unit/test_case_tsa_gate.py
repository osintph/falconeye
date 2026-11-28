"""Correction D: at most one TSA request per interval across ALL worker processes.

gunicorn runs several workers. Pacing inside one process would let two workers
send in the same second, the same class of bug as a per-worker signing key. This
runs the gate from several real processes at once and checks the send times.
"""
import multiprocessing as mp
import os
import time

import pytest

INTERVAL = 0.25
PROCS = 4
PER_PROC = 3


def _worker(db_path, q):
    os.environ["FALCONEYE_DB"] = db_path
    from app.case import tsa_gate
    for _ in range(PER_PROC):
        slot = tsa_gate.reserve(db_path=db_path, interval=INTERVAL)
        delay = slot - time.time()
        if delay > 0:
            time.sleep(delay)
        q.put(time.time())


def test_concurrent_workers_are_spaced_one_interval_apart(tmp_path):
    db = str(tmp_path / "gate.db")
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    procs = [ctx.Process(target=_worker, args=(db, q)) for _ in range(PROCS)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
    times = sorted(q.get(timeout=5) for _ in range(PROCS * PER_PROC))
    gaps = [b - a for a, b in zip(times, times[1:])]
    assert len(times) == PROCS * PER_PROC
    # Small tolerance for sleep jitter; without the gate the processes overlap
    # and gaps are near zero.
    assert min(gaps) >= INTERVAL - 0.03, gaps


def test_a_long_queue_is_refused_not_waited_for(tmp_path):
    from app.case import tsa_gate
    db = str(tmp_path / "gate.db")
    now = 1_000_000.0
    with pytest.raises(tsa_gate.GateBusy):
        for _ in range(1000):
            tsa_gate.reserve(db_path=db, interval=1.0, now=now)


def test_a_blocked_upstream_is_not_called(tmp_path):
    from app.utils import host_gate
    db = str(tmp_path / "gate.db")
    host_gate.block("wayback", 60, db_path=db)
    with pytest.raises(host_gate.GateBlocked):
        host_gate.reserve("wayback", 1.0, db_path=db)
    host_gate.reserve("tsa", 1.0, db_path=db)  # other gates are independent
