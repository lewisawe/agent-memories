"""Serializable case-claim coordination.

Guarantees that concurrent agents never double-process a case (and therefore never
file duplicate suspicious-activity reports). The claim runs in a SERIALIZABLE
transaction; if two agents race, exactly one commits and the others see the case as
already claimed. This is the correctness property a vector store alone cannot provide.
"""
import psycopg

from . import db


class CaseAlreadyClaimed(Exception):
    def __init__(self, case_id: str, owner: str):
        self.case_id = case_id
        self.owner = owner
        super().__init__(f"case {case_id} already claimed by {owner}")


def claim_case(case_id: str, agent_id: str) -> dict:
    """Attempt to claim a case. Returns {'won': bool, 'owner': agent_id}.

    Uses INSERT ... the PK on case_claims(case_id) plus SERIALIZABLE isolation to
    ensure a single winner even under concurrent contention.
    """
    def txn(cur: psycopg.Cursor) -> dict:
        cur.execute("SELECT agent_id FROM case_claims WHERE case_id = %s", (case_id,))
        existing = cur.fetchone()
        if existing:
            return {"won": False, "owner": existing[0]}
        cur.execute(
            "INSERT INTO case_claims (case_id, agent_id) VALUES (%s, %s)",
            (case_id, agent_id),
        )
        cur.execute("UPDATE cases SET status = 'claimed' WHERE case_id = %s", (case_id,))
        return {"won": True, "owner": agent_id}

    try:
        return db.run_serializable(txn)
    except psycopg.errors.UniqueViolation:
        # lost the race after the read; report the actual owner
        with db.connect() as conn:
            row = conn.execute(
                "SELECT agent_id FROM case_claims WHERE case_id = %s", (case_id,)
            ).fetchone()
        return {"won": False, "owner": row[0] if row else "unknown"}
