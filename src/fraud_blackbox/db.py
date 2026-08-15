"""CockroachDB connection helpers.

Long-running processes (the API / Lambda) use a persistent connection pool so the
cross-region TLS + auth handshake is paid once, not per request. One-shot CLI scripts
use direct connections so they exit immediately without lingering pool threads.
Pooling is enabled when DB_POOL=1 or when running in Lambda.
"""
import atexit
import contextlib
import os
import time
from typing import Callable, Iterator

import psycopg
from psycopg_pool import ConnectionPool

from . import config

_pool: ConnectionPool | None = None


def _use_pool() -> bool:
    return os.getenv("DB_POOL") == "1" or bool(os.getenv("AWS_LAMBDA_FUNCTION_NAME"))


def pool() -> ConnectionPool:
    global _pool
    if _pool is None:
        _pool = ConnectionPool(
            config.DATABASE_URL,
            min_size=1, max_size=24, timeout=30,
            kwargs={"application_name": "fraud-blackbox"},
            check=ConnectionPool.check_connection,
            open=True,
        )
        atexit.register(lambda: _pool and _pool.close())
    return _pool


@contextlib.contextmanager
def connect(autocommit: bool = True) -> Iterator[psycopg.Connection]:
    if _use_pool():
        with pool().connection() as conn:
            conn.autocommit = autocommit
            yield conn
    else:
        conn = psycopg.connect(config.DATABASE_URL, autocommit=autocommit,
                               application_name="fraud-blackbox")
        try:
            yield conn
        finally:
            conn.close()


def run_serializable(fn: Callable[[psycopg.Cursor], object], max_retries: int = 5):
    """Run fn inside a SERIALIZABLE transaction, retrying on 40001 (serialization failure).

    CockroachDB is SERIALIZABLE by default. Concurrent claims on the same case cause one
    txn to fail with a retryable error; we retry with backoff so exactly one writer wins.
    """
    attempt = 0
    while True:
        try:
            if _use_pool():
                with pool().connection() as conn:
                    conn.autocommit = False
                    try:
                        with conn.cursor() as cur:
                            result = fn(cur)
                        conn.commit()
                        return result
                    except BaseException:
                        conn.rollback()
                        raise
            else:
                with psycopg.connect(config.DATABASE_URL, autocommit=False,
                                     application_name="fraud-blackbox") as conn:
                    with conn.cursor() as cur:
                        result = fn(cur)
                    conn.commit()
                    return result
        except psycopg.errors.SerializationFailure:
            attempt += 1
            if attempt > max_retries:
                raise
            time.sleep(0.05 * (2 ** attempt))


def now_hlc() -> str:
    """Return the current cluster logical timestamp (for AS OF SYSTEM TIME replay)."""
    with connect() as conn:
        return conn.execute("SELECT cluster_logical_timestamp()::string").fetchone()[0]


def db_latency_ms() -> float:
    """Round-trip latency of a trivial query on an already-open connection."""
    with connect() as conn:
        t = time.perf_counter()
        conn.execute("SELECT 1")
        return round((time.perf_counter() - t) * 1000, 1)
