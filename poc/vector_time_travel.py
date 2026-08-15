"""
POC: validate the core design risk for the fraud-triage black box.

Question we must answer before building:
  1. Can CockroachDB store + index vectors and do similarity search?
  2. Does AS OF SYSTEM TIME give point-in-time historical reads?
  3. Does vector similarity search work WHEN COMBINED WITH AS OF SYSTEM TIME?
     (the "replay what the agent recalled at time T" beat)
  4. If the vector INDEX can't serve historical reads, does the brute-force
     recompute fallback still work at a past timestamp?

Run: uv run python poc/vector_time_travel.py
Reads DB creds from .env, embeds text via Bedrock Titan v2 (us-east-1).
"""

import json
import os
import time

import boto3
import psycopg
from dotenv import load_dotenv

load_dotenv()

DBURL = None
with open(".env") as fh:
    for line in fh:
        line = line.strip()
        if line.startswith("postgresql://"):
            DBURL = line
            break
assert DBURL, "no postgresql:// connection string found in .env"

EMBED_MODEL = "amazon.titan-embed-text-v2:0"
DIM = 256
_session = boto3.Session(profile_name=os.getenv("AWS_PROFILE", "simi-ops"))
bedrock = _session.client("bedrock-runtime", region_name="us-east-1")


def embed(text: str) -> list[float]:
    body = json.dumps({"inputText": text, "dimensions": DIM, "normalize": True})
    resp = bedrock.invoke_model(modelId=EMBED_MODEL, body=body)
    return json.loads(resp["body"].read())["embedding"]


def vec_literal(v: list[float]) -> str:
    return "[" + ",".join(f"{x:.6f}" for x in v) + "]"


def ok(label, cond):
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}")
    return cond


BATCH1 = [
    "Customer wired $9,500 to a new offshore account, just under the $10k reporting threshold.",
    "Multiple small deposits totaling $30k across five branches in one day (structuring).",
    "Card used in two countries within 20 minutes, geographically impossible travel.",
    "Dormant account suddenly received a large crypto exchange payout.",
]
BATCH2 = [
    "New payee added then immediately paid $9,800, just below the reporting limit.",
    "Payroll deposit followed by normal grocery spend, consistent with prior months.",
]
QUERY = "Transfer sized right below the 10k threshold to avoid being reported."


def main():
    results = {}
    with psycopg.connect(DBURL, autocommit=True) as conn:
        cur = conn.cursor()

        cur.execute("DROP TABLE IF EXISTS poc_memory")
        cur.execute(f"""
            CREATE TABLE poc_memory (
                id INT PRIMARY KEY DEFAULT unique_rowid(),
                content TEXT NOT NULL,
                embedding VECTOR({DIM}) NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )
        """)

        # 1. vector index
        index_ok = False
        for ddl in (
            f"CREATE VECTOR INDEX ON poc_memory (embedding)",
            f"CREATE INDEX ON poc_memory USING cspann (embedding)",
        ):
            try:
                cur.execute(ddl)
                index_ok = True
                print(f"  vector index created via: {ddl}")
                break
            except Exception as e:  # noqa: BLE001
                print(f"  index DDL failed ({ddl}): {str(e)[:120]}")
        results["vector_index_created"] = index_ok

        # insert batch 1
        for text in BATCH1:
            cur.execute("INSERT INTO poc_memory (content, embedding) VALUES (%s, %s)",
                        (text, vec_literal(embed(text))))

        # capture a timestamp AFTER batch1, BEFORE batch2
        cur.execute("SELECT cluster_logical_timestamp()::string")
        ts_after_b1 = cur.fetchone()[0]
        print(f"  snapshot ts after batch1: {ts_after_b1}")
        time.sleep(1)

        # insert batch 2
        for text in BATCH2:
            cur.execute("INSERT INTO poc_memory (content, embedding) VALUES (%s, %s)",
                        (text, vec_literal(embed(text))))

        q = vec_literal(embed(QUERY))

        # 2. current similarity search
        print("\n[Test A] current vector similarity search (top 3):")
        cur.execute(
            "SELECT content, embedding <-> %s::vector AS dist FROM poc_memory "
            "ORDER BY dist LIMIT 3", (q,))
        rows_now = cur.fetchall()
        for content, dist in rows_now:
            print(f"    {dist:.4f}  {content[:70]}")
        results["current_search"] = ok("returns results", len(rows_now) == 3)

        # 3. time-travel row count isolation
        print("\n[Test B] AS OF SYSTEM TIME row-count isolation:")
        cur.execute("SELECT count(*) FROM poc_memory")
        cnt_now = cur.fetchone()[0]
        cur.execute(f"SELECT count(*) FROM poc_memory AS OF SYSTEM TIME '{ts_after_b1}'")
        cnt_hist = cur.fetchone()[0]
        print(f"    now={cnt_now}  as_of_after_batch1={cnt_hist} (expect {len(BATCH1)})")
        results["time_travel_isolation"] = ok(
            "historical count excludes batch2",
            cnt_now == len(BATCH1) + len(BATCH2) and cnt_hist == len(BATCH1))

        # 4. THE KEY TEST: vector search combined with AS OF SYSTEM TIME
        print("\n[Test C] vector similarity search AS OF SYSTEM TIME (the replay beat):")
        try:
            cur.execute(
                f"SELECT content, embedding <-> %s::vector AS dist "
                f"FROM poc_memory AS OF SYSTEM TIME '{ts_after_b1}' "
                f"ORDER BY dist LIMIT 3", (q,))
            rows_hist = cur.fetchall()
            for content, dist in rows_hist:
                print(f"    {dist:.4f}  {content[:70]}")
            # historical recall must NOT contain any batch2 text
            b2_leaked = any(c in BATCH2 for c, _ in rows_hist)
            results["vector_plus_aost"] = ok(
                "vector search works at past timestamp and excludes batch2",
                len(rows_hist) > 0 and not b2_leaked)
        except Exception as e:  # noqa: BLE001
            print(f"    ERROR: {str(e)[:200]}")
            results["vector_plus_aost"] = ok("vector search at past timestamp", False)

        # 5. brute-force fallback at AOST (force no index) in case Test C relied on index
        print("\n[Test D] brute-force vector recompute at AS OF SYSTEM TIME (fallback):")
        try:
            cur.execute(
                f"SELECT content, embedding <-> %s::vector AS dist "
                f"FROM poc_memory@primary AS OF SYSTEM TIME '{ts_after_b1}' "
                f"ORDER BY dist LIMIT 3", (q,))
            rows_bf = cur.fetchall()
            for content, dist in rows_bf:
                print(f"    {dist:.4f}  {content[:70]}")
            results["bruteforce_fallback_aost"] = ok("fallback works", len(rows_bf) > 0)
        except Exception as e:  # noqa: BLE001
            print(f"    ERROR: {str(e)[:200]}")
            results["bruteforce_fallback_aost"] = ok("fallback works", False)

        cur.execute("DROP TABLE IF EXISTS poc_memory")

    print("\n==== POC SUMMARY ====")
    for k, v in results.items():
        print(f"  {'PASS' if v else 'FAIL'}  {k}")
    critical = results.get("vector_plus_aost") or results.get("bruteforce_fallback_aost")
    print("\nVERDICT:", "GO - time-travel semantic recall is viable"
          if (results.get("current_search") and results.get("time_travel_isolation") and critical)
          else "NEEDS REVIEW - see failures above")


if __name__ == "__main__":
    main()
