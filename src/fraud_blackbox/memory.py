"""Append-only memory ledger: writes, semantic recall, and time-travel replay."""
import json
import re
import uuid
from decimal import Decimal

from . import db
from .embeddings import embed, vec_literal

_HLC_RE = re.compile(r"^\d+(\.\d+)?$")


def _valid_hlc(hlc: str) -> str:
    """Validate an HLC/decimal timestamp before inlining into AS OF SYSTEM TIME."""
    s = str(hlc)
    if not _HLC_RE.match(s):
        raise ValueError(f"invalid HLC timestamp: {hlc!r}")
    return s


# ---------------------------------------------------------------- writes (append-only)
def write_memory(agent_id: str, kind: str, content: str,
                 case_id: str | None = None, meta: dict | None = None) -> str:
    """Append one immutable memory row. Returns memory_id."""
    emb = vec_literal(embed(content))
    mid = str(uuid.uuid4())
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO agent_memory (memory_id, case_id, agent_id, kind, content, embedding, meta) "
            "VALUES (%s, %s, %s, %s, %s, %s::vector, %s)",
            (mid, case_id, agent_id, kind, content, emb, json.dumps(meta or {})),
        )
    return mid


def add_known_pattern(label: str, description: str, severity: str = "medium") -> str:
    emb = vec_literal(embed(f"{label}. {description}"))
    pid = str(uuid.uuid4())
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO known_patterns (pattern_id, label, description, severity, embedding) "
            "VALUES (%s, %s, %s, %s, %s::vector)",
            (pid, label, description, severity, emb),
        )
    return pid


# ---------------------------------------------------------------- semantic recall
def recall_patterns(query_text: str, k: int = 3) -> list[dict]:
    q = vec_literal(embed(query_text))
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT pattern_id, label, description, severity, "
            "       embedding <-> %s::vector AS dist "
            "FROM known_patterns ORDER BY dist LIMIT %s",
            (q, k),
        ).fetchall()
    return [{"pattern_id": str(r[0]), "label": r[1], "description": r[2],
             "severity": r[3], "distance": float(r[4])} for r in rows]


def recall_memory(query_text: str, k: int = 5, as_of_hlc: str | None = None,
                  exclude_case: str | None = None) -> list[dict]:
    """Semantic recall over the memory ledger, optionally AS OF a past timestamp.

    This is the core replay primitive: passing as_of_hlc reconstructs what the agent
    could have recalled at that instant, excluding anything written afterwards.
    """
    q = vec_literal(embed(query_text))
    aost = f" AS OF SYSTEM TIME '{_valid_hlc(as_of_hlc)}'" if as_of_hlc else ""
    where = "WHERE case_id IS DISTINCT FROM %s" if exclude_case else "WHERE true"
    sql = (f"SELECT memory_id, case_id, agent_id, kind, content, ts, "
           f"       embedding <-> %s::vector AS dist "
           f"FROM agent_memory{aost} {where} ORDER BY dist LIMIT %s")
    # bind params in SQL text order: vector (SELECT), optional exclude_case (WHERE), limit
    ordered = [q] + ([exclude_case] if exclude_case else []) + [k]
    with db.connect() as conn:
        rows = conn.execute(sql, ordered).fetchall()
    return [{"memory_id": str(r[0]), "case_id": str(r[1]) if r[1] else None,
             "agent_id": r[2], "kind": r[3], "content": r[4],
             "ts": r[5].isoformat(), "distance": float(r[6])} for r in rows]


# ---------------------------------------------------------------- time-travel replay
def replay_case(case_id: str) -> dict:
    """Reconstruct the agent's exact memory and recall at the moment it decided a case.

    Two independent reconstructions are returned:
      * ledger_at_decision: append-only rows with ts <= decision time (durable, no GC limit)
      * as_of_snapshot: the same view via AS OF SYSTEM TIME (native, GC-window bounded)
    They should agree, which is the auditability proof.
    """
    with db.connect() as conn:
        d = conn.execute(
            "SELECT decision_id, action, rationale, confidence, snapshot_hlc, "
            "       recalled_ids, model_id, decided_at, agent_id "
            "FROM decisions WHERE case_id = %s ORDER BY decided_at DESC LIMIT 1",
            (case_id,),
        ).fetchone()
        if not d:
            return {"case_id": case_id, "decided": False}

        decision = {
            "decision_id": str(d[0]), "action": d[1], "rationale": d[2],
            "confidence": d[3], "snapshot_hlc": str(d[4]),
            "recalled_ids": d[5], "model_id": d[6],
            "decided_at": d[7].isoformat(), "agent_id": d[8],
        }
        hlc = _valid_hlc(decision["snapshot_hlc"])

        # resolve which recalled ids were known typologies, for display
        rids = decision["recalled_ids"] or []
        if rids:
            labs = conn.execute(
                "SELECT label FROM known_patterns WHERE pattern_id::string = ANY(%s)", (rids,)
            ).fetchall()
            decision["recalled_typologies"] = [r[0] for r in labs]
        else:
            decision["recalled_typologies"] = []

        # durable reconstruction from the append-only ledger
        ledger = conn.execute(
            "SELECT memory_id, kind, content, ts FROM agent_memory "
            "WHERE case_id = %s AND ts <= (SELECT decided_at FROM decisions WHERE decision_id = %s) "
            "ORDER BY ts",
            (case_id, decision["decision_id"]),
        ).fetchall()

        # native reconstruction via AS OF SYSTEM TIME
        as_of = conn.execute(
            f"SELECT memory_id, kind, content, ts FROM agent_memory AS OF SYSTEM TIME '{hlc}' "
            f"WHERE case_id = %s ORDER BY ts",
            (case_id,),
        ).fetchall()

    def fmt(rows):
        return [{"memory_id": str(r[0]), "kind": r[1], "content": r[2],
                 "ts": r[3].isoformat()} for r in rows]

    return {
        "case_id": case_id,
        "decided": True,
        "decision": decision,
        "ledger_at_decision": fmt(ledger),
        "as_of_snapshot": fmt(as_of),
        "reconstructions_agree": len(ledger) == len(as_of),
    }
