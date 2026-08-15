"""Case ingestion and lookup."""
import uuid

from . import db


def create_case(description: str, amount: float | None = None, currency: str = "USD",
                external_ref: str | None = None, customer_ref: str | None = None) -> str:
    cid = str(uuid.uuid4())
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO cases (case_id, external_ref, customer_ref, amount, currency, description) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (cid, external_ref, customer_ref, amount, currency, description),
        )
    return cid


def get_case(case_id: str) -> dict | None:
    with db.connect() as conn:
        r = conn.execute(
            "SELECT case_id, external_ref, customer_ref, amount, currency, description, "
            "       status, created_at FROM cases WHERE case_id = %s",
            (case_id,),
        ).fetchone()
    if not r:
        return None
    return {"case_id": str(r[0]), "external_ref": r[1], "customer_ref": r[2],
            "amount": float(r[3]) if r[3] is not None else None, "currency": r[4],
            "description": r[5], "status": r[6], "created_at": r[7].isoformat()}


def list_cases(limit: int = 50) -> list[dict]:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT c.case_id, c.description, c.amount, c.currency, c.status, c.created_at, "
            "       d.action, d.decided_at "
            "FROM cases c LEFT JOIN decisions d ON d.case_id = c.case_id "
            "ORDER BY c.created_at DESC LIMIT %s",
            (limit,),
        ).fetchall()
    return [{"case_id": str(r[0]), "description": r[1],
             "amount": float(r[2]) if r[2] is not None else None, "currency": r[3],
             "status": r[4], "created_at": r[5].isoformat(),
             "action": r[6], "decided_at": r[7].isoformat() if r[7] else None}
            for r in rows]
