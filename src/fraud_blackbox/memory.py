"""Append-only memory ledger: writes, semantic recall, time-travel replay, and the
tamper-evident hash chain that makes the ledger a verifiable black box."""
import hashlib
import json
import re
import struct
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
# Hash-chain versions.
#   v1: sha256(prev_hash | memory_id | kind | content)
#       -- the original chain. Only protects three fields. Kept verifiable forever.
#   v2: sha256(prev_hash | memory_id | case_id | agent_id | kind | content
#              | canonical(embedding) | canonical(meta))
#       -- protects every decision-driving field available at write time.
# The hash_version column records which algorithm produced a row's row_hash so mixed
# ledgers (legacy + v1 + v2) all verify under their own rules.
HASH_VERSION_ALGORITHMS = {
    1: "sha256(prev_hash | memory_id | kind | content)",
    2: ("sha256(prev_hash | memory_id | case_id | agent_id | kind | content "
        "| embedding | meta), chained per case"),
}
CURRENT_HASH_VERSION = 2


def _f32(x) -> float:
    """Round a float through IEEE-754 single precision.

    CockroachDB stores VECTOR values as float32, so a written float64 comes back rounded.
    Folding both the write-time literal and the read-back value through float32 makes the
    canonical form stable across the DB round trip.
    """
    return struct.unpack("<f", struct.pack("<f", float(x)))[0]


def _canonical_vector(v) -> str:
    """Canonical string form of an embedding for hashing, stable across DB round trips.

    Accepts either the literal string we insert ('[..]') or the value CockroachDB returns
    (string or sequence). Every element is folded through float32 and formatted to the same
    6-decimal precision as vec_literal, so write-time and read-time hashes match.
    """
    return "[" + ",".join(f"{_f32(x):.6f}" for x in _parse_vector(v)) + "]"


def _canonical_json(m) -> str:
    """Canonical JSON for hashing meta, stable across DB round trips.

    Accepts a dict (as psycopg returns JSONB) or a JSON string (as we insert). Keys are
    sorted and whitespace is fixed so semantically identical meta hashes identically.
    """
    if m is None:
        m = {}
    if isinstance(m, (bytes, bytearray)):
        m = m.decode("utf-8")
    if isinstance(m, str):
        try:
            m = json.loads(m)
        except (ValueError, TypeError):
            pass
    return json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def row_hash(prev_hash: str, memory_id: str, kind: str, content: str) -> str:
    """v1 chain hash linking a memory row to its predecessor.

    Chained per case: each row's hash folds in the previous row's hash, so altering,
    reordering, or deleting any historical row breaks every hash after it. v1 only covers
    memory_id, kind, and content; it does NOT protect case_id, agent_id, embedding, or meta.
    """
    h = hashlib.sha256()
    h.update(f"{prev_hash or ''}|{memory_id}|{kind}|{content}".encode("utf-8"))
    return h.hexdigest()


def row_hash_v2(prev_hash: str, memory_id: str, case_id, agent_id: str, kind: str,
                content: str, embedding, meta) -> str:
    """v2 chain hash protecting every decision-driving field available at write time.

    Extends v1 to also bind case_id, agent_id, the embedding, and meta into the chain, so
    tampering with any of them (not just content) breaks verification. embedding and meta
    are canonicalized first so the recomputed hash matches a DB round trip.
    """
    parts = [
        prev_hash or "",
        memory_id,
        "" if case_id is None else str(case_id),
        agent_id or "",
        kind,
        content,
        _canonical_vector(embedding),
        _canonical_json(meta),
    ]
    h = hashlib.sha256()
    h.update("|".join(parts).encode("utf-8"))
    return h.hexdigest()


def _expected_hash(prev: str, r: dict) -> tuple[int, str]:
    """Return (version, expected_row_hash) for a row given the running prev hash."""
    version = 2 if r.get("hash_version") == 2 else 1
    if version == 2:
        expected = row_hash_v2(prev, r["memory_id"], r.get("case_id"), r.get("agent_id"),
                               r["kind"], r["content"], r.get("embedding"), r.get("meta"))
    else:
        expected = row_hash(prev, r["memory_id"], r["kind"], r["content"])
    return version, expected


def verify_chain(rows: list[dict]) -> dict:
    """Recompute the per-case hash chain over ordered rows. Pure function (unit-testable).

    rows: dicts with memory_id, kind, content, prev_hash, row_hash, hash_version and (for
    v2 rows) case_id, agent_id, embedding, meta; ordered by ts. Each row is verified under
    its own hash_version, so legacy, v1, and v2 rows can coexist in one chain.

    Legacy rows (row_hash is None) predate chaining and are counted, not treated as a break;
    they protect nothing, and the running hash resets after them.
    """
    prev = ""
    checked = v1_checked = v2_checked = legacy = 0
    for i, r in enumerate(rows):
        stored = r.get("row_hash")
        if stored is None:  # legacy row written before chaining existed
            legacy += 1
            prev = ""
            continue
        version, expected = _expected_hash(prev, r)
        # Old v1 data sometimes stored NULL for the first predecessor; preserve that
        # compatibility. Every v2 writer stores the exact predecessor, so v2 verifies it
        # strictly and detects a prev_hash changed to NULL.
        predecessor_ok = r.get("prev_hash") == prev if version == 2 else r.get("prev_hash") in (prev, None)
        if not predecessor_ok or stored != expected:
            return {"ok": False, "broken_at": i, "memory_id": r["memory_id"],
                    "hash_version": version, "checked": checked,
                    "v1_checked": v1_checked, "v2_checked": v2_checked, "legacy_rows": legacy}
        prev = stored
        checked += 1
        if version == 2:
            v2_checked += 1
        else:
            v1_checked += 1
    return {"ok": True, "broken_at": None, "checked": checked,
            "v1_checked": v1_checked, "v2_checked": v2_checked, "legacy_rows": legacy}


# ---------------------------------------------------------------- writes (append-only)
def write_memory(agent_id: str, kind: str, content: str,
                 case_id: str | None = None, meta: dict | None = None) -> str:
    """Append one immutable memory row, extending the per-case v2 hash chain. Returns memory_id.

    The row is hashed with row_hash_v2, binding case_id, agent_id, embedding, and meta into
    the chain in addition to content, and tagged hash_version = 2.
    """
    meta = meta or {}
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
        rh = row_hash_v2(prev, mid, case_id, agent_id, kind, content, emb, meta)
        conn.execute(
            "INSERT INTO agent_memory (memory_id, case_id, agent_id, kind, content, embedding, meta, prev_hash, row_hash, hash_version) "
            "VALUES (%s, %s, %s, %s, %s, %s::vector, %s, %s, %s, %s)",
            (mid, case_id, agent_id, kind, content, emb, json.dumps(meta), prev, rh, CURRENT_HASH_VERSION),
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
        total_v1 = total_v2 = total_legacy = 0
        all_ok = True
        for cid in case_ids:
            rows = conn.execute(
                "SELECT memory_id, kind, content, prev_hash, row_hash, hash_version, "
                "       case_id, agent_id, embedding, meta FROM agent_memory "
                "WHERE case_id = %s ORDER BY ts",
                (cid,),
            ).fetchall()
            ordered = [{"memory_id": str(r[0]), "kind": r[1], "content": r[2],
                        "prev_hash": r[3], "row_hash": r[4], "hash_version": r[5],
                        "case_id": str(r[6]) if r[6] else None, "agent_id": r[7],
                        "embedding": r[8], "meta": r[9]} for r in rows]
            v = verify_chain(ordered)
            total_checked += v["checked"]
            total_v1 += v["v1_checked"]
            total_v2 += v["v2_checked"]
            total_legacy += v["legacy_rows"]
            if not v["ok"]:
                all_ok = False
            results.append({"case_id": cid, "rows": len(ordered), **v})
    return {"ok": all_ok, "cases_checked": len(case_ids), "rows_verified": total_checked,
            "v1_rows_verified": total_v1, "v2_rows_verified": total_v2,
            "legacy_rows": total_legacy,
            "current_hash_version": CURRENT_HASH_VERSION,
            "algorithm": HASH_VERSION_ALGORITHMS[CURRENT_HASH_VERSION],
            "algorithms": HASH_VERSION_ALGORITHMS,
            "note": ("v1 rows only protect memory_id, kind, content; v2 additionally protects "
                     "case_id, agent_id, embedding, and meta. Legacy rows predate chaining and "
                     "protect nothing."),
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
def compare_reconstructions(ledger_rows: list[dict], aost_rows: list[dict]) -> dict:
    """Ordered content-level equality of two memory reconstructions. Pure/testable.

    Each row is a dict with memory_id, kind, content, ts. Compares element-wise on those
    four fields rather than trusting row counts: two reconstructions can have the same
    length yet disagree on content, which a len()==len() check would wrongly pass. Reports
    every positional mismatch with both sides for debugging.
    """
    def key(r):
        if r is None:
            return None
        return (str(r.get("memory_id")), r.get("kind"), r.get("content"), r.get("ts"))

    mismatches = []
    n = max(len(ledger_rows), len(aost_rows))
    for i in range(n):
        left = ledger_rows[i] if i < len(ledger_rows) else None
        right = aost_rows[i] if i < len(aost_rows) else None
        if key(left) != key(right):
            mismatches.append({"index": i, "ledger": key(left), "as_of": key(right)})
    return {"agree": not mismatches and len(ledger_rows) == len(aost_rows),
            "ledger_rows": len(ledger_rows), "as_of_rows": len(aost_rows),
            "mismatches": mismatches}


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

    led = fmt(ledger)
    aost = fmt(as_of)
    recon = compare_reconstructions(led, aost)

    return {
        "case_id": case_id,
        "decided": True,
        "decision": decision,
        "ledger_at_decision": led,
        "as_of_snapshot": aost,
        "reconstructions_agree": recon["agree"],
        "reconstruction_diff": recon,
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
