"""Append-only memory ledger: writes, semantic recall, time-travel replay, and the
tamper-evident hash chain that makes the ledger a verifiable black box."""
import hashlib
import json
import re
import uuid

from . import db
from .embeddings import embed, vec_literal

_HLC_RE = re.compile(r"^\d+(\.\d+)?$")


def _valid_hlc(hlc: str) -> str:
    """Validate an HLC/decimal timestamp before inlining into AS OF SYSTEM TIME."""
    s = str(hlc)
    if not _HLC_RE.match(s):
        raise ValueError(f"invalid HLC timestamp: {hlc!r}")
    return s


# ---------------------------------------------------------------- tamper-evident chain
def row_hash(prev_hash: str, memory_id: str, kind: str, content: str) -> str:
    """Deterministic hash linking a memory row to its predecessor.

    Chained per case: each row's hash folds in the previous row's hash, so altering,
    reordering, or deleting any historical row breaks every hash after it. This is the
    integrity guarantee that turns an append-only table into a verifiable ledger.
    """
    h = hashlib.sha256()
    h.update(f"{prev_hash or ''}|{memory_id}|{kind}|{content}".encode("utf-8"))
    return h.hexdigest()


def verify_chain(rows: list[dict]) -> dict:
    """Recompute the hash chain over ordered rows. Pure function (unit-testable).

    rows: dicts with memory_id, kind, content, prev_hash, row_hash, ordered by ts.
    Legacy rows (row_hash is None) are counted but not treated as a break.
    """
    prev = ""
    checked = 0
    for i, r in enumerate(rows):
        stored = r.get("row_hash")
        if stored is None:  # legacy row written before chaining existed
            prev = ""
            continue
        expected = row_hash(prev, r["memory_id"], r["kind"], r["content"])
        if r.get("prev_hash") not in (prev, None) or stored != expected:
            return {"ok": False, "broken_at": i, "memory_id": r["memory_id"], "checked": checked}
        prev = stored
        checked += 1
    return {"ok": True, "broken_at": None, "checked": checked}


# ---------------------------------------------------------------- writes (append-only)
def write_memory(agent_id: str, kind: str, content: str,
                 case_id: str | None = None, meta: dict | None = None) -> str:
    """Append one immutable memory row, extending the per-case hash chain. Returns memory_id."""
    emb = vec_literal(embed(content))
    mid = str(uuid.uuid4())
    with db.connect() as conn:
        prev = ""
        if case_id:
            row = conn.execute(
                "SELECT row_hash FROM agent_memory WHERE case_id = %s AND row_hash IS NOT NULL "
                "ORDER BY ts DESC LIMIT 1",
                (case_id,),
            ).fetchone()
            prev = row[0] if row and row[0] else ""
        rh = row_hash(prev, mid, kind, content)
        conn.execute(
            "INSERT INTO agent_memory (memory_id, case_id, agent_id, kind, content, embedding, meta, prev_hash, row_hash) "
            "VALUES (%s, %s, %s, %s, %s, %s::vector, %s, %s, %s)",
            (mid, case_id, agent_id, kind, content, emb, json.dumps(meta or {}), prev, rh),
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


def verify_integrity(case_id: str | None = None) -> dict:
    """Walk the append-only chain and prove no row was altered, reordered, or removed.

    Verifies per-case chains (each case is written by a single claim-owning agent, so its
    rows form one ordered chain). Returns an overall verdict plus per-case results.
    """
    with db.connect() as conn:
        if case_id:
            case_ids = [case_id]
        else:
            case_ids = [str(r[0]) for r in conn.execute(
                "SELECT DISTINCT case_id FROM agent_memory WHERE case_id IS NOT NULL"
            ).fetchall()]
        results = []
        total_checked = 0
        all_ok = True
        for cid in case_ids:
            rows = conn.execute(
                "SELECT memory_id, kind, content, prev_hash, row_hash FROM agent_memory "
                "WHERE case_id = %s ORDER BY ts",
                (cid,),
            ).fetchall()
            ordered = [{"memory_id": str(r[0]), "kind": r[1], "content": r[2],
                        "prev_hash": r[3], "row_hash": r[4]} for r in rows]
            v = verify_chain(ordered)
            total_checked += v["checked"]
            if not v["ok"]:
                all_ok = False
            results.append({"case_id": cid, "rows": len(ordered), **v})
    return {"ok": all_ok, "cases_checked": len(case_ids), "rows_verified": total_checked,
            "algorithm": "sha256(prev_hash | memory_id | kind | content), chained per case",
            "results": results}


# ---------------------------------------------------------------- SQL builders (transparency)
def recall_memory_sql(as_of_hlc: str | None = None, exclude_case: str | None = None) -> str:
    """The exact statement recall_memory runs, for the 'show the query' UI toggle."""
    aost = f" AS OF SYSTEM TIME '{_valid_hlc(as_of_hlc)}'" if as_of_hlc else ""
    where = "WHERE case_id IS DISTINCT FROM $case" if exclude_case else "WHERE true"
    return (f"SELECT memory_id, case_id, agent_id, kind, content, ts,\n"
            f"       embedding <-> $query::vector AS dist\n"
            f"FROM agent_memory{aost} {where}\nORDER BY dist LIMIT $k")


def recall_patterns_sql(as_of_hlc: str | None = None) -> str:
    aost = f" AS OF SYSTEM TIME '{_valid_hlc(as_of_hlc)}'" if as_of_hlc else ""
    return (f"SELECT pattern_id, label, description, severity,\n"
            f"       embedding <-> $query::vector AS dist\n"
            f"FROM known_patterns{aost} ORDER BY dist LIMIT $k")


# ---------------------------------------------------------------- semantic recall
def recall_patterns(query_text: str, k: int = 3, as_of_hlc: str | None = None) -> list[dict]:
    q = vec_literal(embed(query_text))
    aost = f" AS OF SYSTEM TIME '{_valid_hlc(as_of_hlc)}'" if as_of_hlc else ""
    with db.connect() as conn:
        rows = conn.execute(
            f"SELECT pattern_id, label, description, severity, "
            f"       embedding <-> %s::vector AS dist "
            f"FROM known_patterns{aost} ORDER BY dist LIMIT %s",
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


def recall_prior_decisions(query_text: str, k: int = 3, exclude_case: str | None = None) -> list[dict]:
    """Recall the agent's OWN prior decisions on semantically similar cases.

    This is where memory compounds: the second time the agent sees a pattern, it finds the
    case it already decided and can apply consistent treatment. Nearest neighbour is taken
    over each decided case's observation embedding.
    """
    q = vec_literal(embed(query_text))
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT d.case_id, d.action, d.confidence, c.description, "
            "       min(m.embedding <-> %s::vector) AS dist "
            "FROM decisions d "
            "JOIN cases c ON c.case_id = d.case_id "
            "JOIN agent_memory m ON m.case_id = d.case_id AND m.kind = 'observation' "
            "WHERE d.case_id IS DISTINCT FROM %s "
            "GROUP BY d.case_id, d.action, d.confidence, c.description, d.decided_at "
            "ORDER BY dist LIMIT %s",
            (q, exclude_case, k),
        ).fetchall()
    return [{"case_id": str(r[0]), "action": r[1],
             "confidence": float(r[2]) if r[2] is not None else None,
             "description": r[3], "distance": float(r[4])} for r in rows]


# ---------------------------------------------------------------- time-travel replay
def replay_case(case_id: str) -> dict:
    """Reconstruct the agent's exact memory and recall at the moment it decided a case."""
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

        # the precedents the agent recalled at decision time (memory compounding), read
        # faithfully from the recall row's meta written into the append-only ledger
        recall_row = conn.execute(
            "SELECT meta FROM agent_memory WHERE case_id = %s AND kind = 'recall' ORDER BY ts LIMIT 1",
            (case_id,),
        ).fetchone()
        meta = recall_row[0] if recall_row and recall_row[0] else {}
        decision["precedents"] = meta.get("precedents", []) if isinstance(meta, dict) else []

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
        "sql": {
            "as_of_system_time": (
                f"SELECT memory_id, kind, content, ts FROM agent_memory\n"
                f"AS OF SYSTEM TIME '{hlc}'\nWHERE case_id = $case ORDER BY ts"),
        },
    }


def counterfactual(case_id: str) -> dict:
    """Would a typology added AFTER the decision change what the agent recalls?

    Compares the nearest typologies at the decision snapshot (AS OF SYSTEM TIME) against
    the live set. If a newly-added typology now ranks above what drove the decision, the
    replay flags that the outcome could differ, without mutating any history.
    """
    with db.connect() as conn:
        d = conn.execute(
            "SELECT snapshot_hlc, action, decided_at FROM decisions "
            "WHERE case_id = %s ORDER BY decided_at DESC LIMIT 1",
            (case_id,),
        ).fetchone()
        if not d:
            return {"case_id": case_id, "decided": False}
        hlc = _valid_hlc(str(d[0]))
        action, decided_at = d[1], d[2]
        case = conn.execute("SELECT description FROM cases WHERE case_id = %s", (case_id,)).fetchone()
        if not case:
            return {"case_id": case_id, "decided": False}
        desc = case[0]

    then = recall_patterns(desc, k=3, as_of_hlc=hlc)
    now = recall_patterns(desc, k=3)
    then_ids = {p["pattern_id"] for p in then}
    newly_ranked = [p for p in now if p["pattern_id"] not in then_ids]
    top_changed = bool(then) and bool(now) and then[0]["pattern_id"] != now[0]["pattern_id"]

    if newly_ranked and top_changed:
        verdict = ("A typology added after this decision now ranks nearest. Replaying today, "
                   "the agent would recall a different top typology, so the decision could differ.")
    elif newly_ranked:
        verdict = ("A typology added after this decision now appears in recall, but the nearest "
                   "match is unchanged, so the decision would likely stand.")
    else:
        verdict = "No typologies added since this decision affect recall. The decision is stable."

    return {"case_id": case_id, "decided": True, "action": action,
            "decided_at": decided_at.isoformat(), "snapshot_hlc": hlc,
            "then": then, "now": now, "newly_ranked": newly_ranked,
            "top_changed": top_changed, "verdict": verdict}


# ---------------------------------------------------------------- vector-space map (PCA)
def _parse_vector(v) -> list[float]:
    """Parse a CockroachDB VECTOR value (returned as a '[...]' string) into floats."""
    if isinstance(v, (list, tuple)):
        return [float(x) for x in v]
    return [float(x) for x in str(v).strip().lstrip("[").rstrip("]").split(",") if x.strip()]


def pca_2d(matrix: list[list[float]]) -> list[list[float]]:
    """Project high-dimensional vectors to 2D via PCA (SVD on the centered matrix).

    Pure numeric helper (unit-testable). Returns one [x, y] per input row.
    """
    import numpy as np

    a = np.asarray(matrix, dtype=float)
    if a.ndim != 2 or a.shape[0] == 0:
        return []
    if a.shape[0] == 1:
        return [[0.0, 0.0]]
    centered = a - a.mean(axis=0)
    # economy SVD; principal components are the leading right-singular vectors
    _, _, vt = np.linalg.svd(centered, full_matrices=False)
    comps = vt[:2]
    if comps.shape[0] < 2:  # degenerate (rank 1): pad second axis with zeros
        comps = np.vstack([comps, np.zeros((2 - comps.shape[0], comps.shape[1]))])
    coords = centered @ comps.T
    return [[float(x), float(y)] for x, y in coords]


def vector_map(memory_limit: int = 80) -> dict:
    """2D projection of typology and memory embeddings for the semantic-space view."""
    with db.connect() as conn:
        pats = conn.execute(
            "SELECT label, severity, embedding FROM known_patterns"
        ).fetchall()
        mems = conn.execute(
            "SELECT kind, content, case_id, embedding FROM agent_memory "
            "ORDER BY ts DESC LIMIT %s", (memory_limit,)
        ).fetchall()

    points = []
    vectors = []
    for r in pats:
        vectors.append(_parse_vector(r[2]))
        points.append({"type": "pattern", "label": r[0], "severity": r[1]})
    for r in mems:
        vectors.append(_parse_vector(r[3]))
        points.append({"type": "memory", "kind": r[0],
                       "label": (r[1] or "")[:60], "case_id": str(r[2]) if r[2] else None})

    coords = pca_2d(vectors) if len(vectors) >= 2 else [[0.0, 0.0] for _ in vectors]
    for p, xy in zip(points, coords):
        p["x"], p["y"] = xy[0], xy[1]
    return {"points": points, "patterns": len(pats), "memories": len(mems),
            "note": "Server-side PCA over VECTOR(256) embeddings stored in CockroachDB."}
