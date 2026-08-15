"""CockroachDB connection helpers and serializable-retry execution."""
import contextlib
import time
from typing import Callable, Iterator

import psycopg

from . import config


@contextlib.contextmanager
def connect(autocommit: bool = True) -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(config.DATABASE_URL, autocommit=autocommit,
                           application_name="fraud-blackbox")
    try:
        yield conn
    finally:
        conn.close()


def run_serializable(fn: Callable[[psycopg.Cursor], object], max_retries: int = 5):
    """Run fn inside a SERIALIZABLE transaction, retrying on 40001 (serialization failure).

    CockroachDB is SERIALIZABLE by default. Concurrent claims on the same case will
    cause one txn to fail with a retryable error; we retry with backoff so exactly
    one writer wins and the loser observes the committed state.
    """
    attempt = 0
    while True:
        try:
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
        except psycopg.Error:
            raise


def now_hlc() -> str:
    """Return the current cluster logical timestamp (for AS OF SYSTEM TIME replay)."""
    with connect() as conn:
        row = conn.execute("SELECT cluster_logical_timestamp()::string").fetchone()
        return row[0]
