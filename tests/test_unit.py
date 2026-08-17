"""Unit tests for pure helpers (no network/DB/Bedrock).

Run: PYTHONPATH=src uv run pytest -q
"""
import os

import pytest

from fraud_blackbox import config
from fraud_blackbox import memory as mem
from fraud_blackbox.embeddings import vec_literal


def test_vec_literal_formats_vector():
    assert vec_literal([1.0, 2.5, -3.0]) == "[1.000000,2.500000,-3.000000]"


def test_valid_hlc_accepts_numeric_timestamp():
    assert mem._valid_hlc("1786824372074427737.0000000000").startswith("1786824372")


@pytest.mark.parametrize("bad", [
    "1; DROP TABLE cases",
    "now()",
    "'2020-01-01'",
    "abc",
    "",
])
def test_valid_hlc_rejects_injection(bad):
    # AS OF SYSTEM TIME timestamp is inlined, so it must be strictly numeric.
    with pytest.raises(ValueError):
        mem._valid_hlc(bad)


def test_normalize_adds_sslrootcert_when_cert_env_set(monkeypatch):
    monkeypatch.setenv("CRDB_ROOT_CERT", "/var/task/certs/root.crt")
    url = config._normalize("postgresql://u:p@h:26257/db?sslmode=verify-full")
    assert "sslrootcert=/var/task/certs/root.crt" in url


def test_normalize_noop_without_cert_env(monkeypatch):
    monkeypatch.delenv("CRDB_ROOT_CERT", raising=False)
    url = "postgresql://u:p@h:26257/db?sslmode=verify-full"
    assert config._normalize(url) == url


def test_normalize_does_not_duplicate_sslrootcert(monkeypatch):
    monkeypatch.setenv("CRDB_ROOT_CERT", "/x/root.crt")
    url = "postgresql://u:p@h:26257/db?sslmode=verify-full&sslrootcert=already"
    assert config._normalize(url).count("sslrootcert=") == 1


# ---- tamper-evident hash chain ----
def test_row_hash_is_deterministic_and_order_sensitive():
    a = mem.row_hash("", "m1", "observation", "hello")
    assert a == mem.row_hash("", "m1", "observation", "hello")
    # a different predecessor hash changes the row hash (chaining)
    assert a != mem.row_hash("prev", "m1", "observation", "hello")


def _chain(rows):
    """Build a valid chain from (memory_id, kind, content) tuples."""
    out, prev = [], ""
    for mid, kind, content in rows:
        rh = mem.row_hash(prev, mid, kind, content)
        out.append({"memory_id": mid, "kind": kind, "content": content,
                    "prev_hash": prev, "row_hash": rh})
        prev = rh
    return out


def test_verify_chain_accepts_valid_chain():
    chain = _chain([("m1", "observation", "a"), ("m2", "recall", "b"), ("m3", "decision", "c")])
    v = mem.verify_chain(chain)
    assert v["ok"] is True and v["checked"] == 3


def test_verify_chain_detects_tampered_content():
    chain = _chain([("m1", "observation", "a"), ("m2", "recall", "b"), ("m3", "decision", "c")])
    chain[1]["content"] = "TAMPERED"  # mutate a historical row without rehashing
    v = mem.verify_chain(chain)
    assert v["ok"] is False and v["broken_at"] == 1


def test_verify_chain_detects_deleted_row():
    chain = _chain([("m1", "observation", "a"), ("m2", "recall", "b"), ("m3", "decision", "c")])
    del chain[1]  # remove a row: the next row's prev_hash no longer matches
    v = mem.verify_chain(chain)
    assert v["ok"] is False


def test_verify_chain_tolerates_legacy_rows():
    chain = [{"memory_id": "m1", "kind": "observation", "content": "a",
              "prev_hash": None, "row_hash": None}]
    assert mem.verify_chain(chain)["ok"] is True


# ---- v2 hash chain (full-field protection) ----
def _v2_row(prev, mid, case_id, agent_id, kind, content, embedding, meta):
    rh = mem.row_hash_v2(prev, mid, case_id, agent_id, kind, content, embedding, meta)
    return {"memory_id": mid, "case_id": case_id, "agent_id": agent_id, "kind": kind,
            "content": content, "embedding": embedding, "meta": meta,
            "prev_hash": prev, "row_hash": rh, "hash_version": 2}


def _v2_chain(specs):
    """Build a valid v2 chain from dict specs (memory_id, case_id, agent_id, kind, content,
    embedding, meta)."""
    out, prev = [], ""
    for s in specs:
        row = _v2_row(prev, s["memory_id"], s["case_id"], s["agent_id"], s["kind"],
                      s["content"], s["embedding"], s["meta"])
        out.append(row)
        prev = row["row_hash"]
    return out


_V2_SPECS = [
    {"memory_id": "m1", "case_id": "c1", "agent_id": "agent-1", "kind": "observation",
     "content": "wire to shell co", "embedding": "[0.10,0.20,0.30]", "meta": {"amount": 90000}},
    {"memory_id": "m2", "case_id": "c1", "agent_id": "agent-1", "kind": "recall",
     "content": "matched structuring typology", "embedding": "[0.11,0.19,0.31]",
     "meta": {"precedents": ["c0"]}},
    {"memory_id": "m3", "case_id": "c1", "agent_id": "agent-1", "kind": "decision",
     "content": "flag", "embedding": "[0.09,0.21,0.29]", "meta": {"confidence": 0.9}},
]


def test_row_hash_v2_is_deterministic_and_field_sensitive():
    args = ("", "m1", "c1", "agent-1", "observation", "hello", "[1.0,2.0,3.0]", {"b": 2, "a": 1})
    h = mem.row_hash_v2(*args)
    assert h == mem.row_hash_v2(*args)  # deterministic
    # v2 covers strictly more than v1 over the same core fields, so they differ
    assert h != mem.row_hash("", "m1", "observation", "hello")
    # meta key order is canonicalized away
    assert h == mem.row_hash_v2("", "m1", "c1", "agent-1", "observation", "hello",
                                "[1.0,2.0,3.0]", {"a": 1, "b": 2})
    # each protected field changes the hash
    assert h != mem.row_hash_v2("", "m1", "c2", "agent-1", "observation", "hello",
                                "[1.0,2.0,3.0]", {"a": 1, "b": 2})
    assert h != mem.row_hash_v2("", "m1", "c1", "agent-2", "observation", "hello",
                                "[1.0,2.0,3.0]", {"a": 1, "b": 2})


def test_verify_chain_accepts_valid_v2_chain():
    v = mem.verify_chain(_v2_chain(_V2_SPECS))
    assert v["ok"] is True and v["v2_checked"] == 3 and v["v1_checked"] == 0


def test_verify_chain_v2_detects_prev_hash_tamper():
    chain = _v2_chain(_V2_SPECS)
    chain[1]["prev_hash"] = None  # stored link changed without recomputing the row hash
    v = mem.verify_chain(chain)
    assert v["ok"] is False and v["broken_at"] == 1


def test_verify_chain_v2_detects_embedding_tamper():
    chain = _v2_chain(_V2_SPECS)
    chain[1]["embedding"] = "[9.99,9.99,9.99]"  # alter embedding, leave content intact
    v = mem.verify_chain(chain)
    assert v["ok"] is False and v["broken_at"] == 1 and v["hash_version"] == 2


def test_verify_chain_v2_detects_meta_tamper():
    chain = _v2_chain(_V2_SPECS)
    chain[2]["meta"] = {"confidence": 0.1}  # downgrade recorded confidence
    v = mem.verify_chain(chain)
    assert v["ok"] is False and v["broken_at"] == 2


def test_verify_chain_v2_detects_agent_tamper():
    chain = _v2_chain(_V2_SPECS)
    chain[0]["agent_id"] = "impostor"  # reassign who wrote the row
    v = mem.verify_chain(chain)
    assert v["ok"] is False and v["broken_at"] == 0


def test_verify_chain_v1_does_not_protect_embedding_or_meta():
    # A v1 row carries no embedding/meta in its hash, so changing them is invisible to v1
    # verification. This documents that we do NOT pretend v1 protects those fields.
    rh = mem.row_hash("", "m1", "observation", "a")
    row = {"memory_id": "m1", "kind": "observation", "content": "a",
           "embedding": "[1.0]", "meta": {"x": 1}, "prev_hash": "", "row_hash": rh,
           "hash_version": 1}
    assert mem.verify_chain([row])["ok"] is True
    row["embedding"] = "[9.0]"
    row["meta"] = {"x": 999}
    assert mem.verify_chain([row])["ok"] is True  # still valid: v1 never hashed these


def test_verify_chain_mixed_legacy_v1_v2():
    # legacy (unhashed) -> v1 -> v2 in one per-case chain, all verifying under their rules
    legacy = {"memory_id": "m0", "kind": "observation", "content": "old",
              "prev_hash": None, "row_hash": None, "hash_version": None}
    rh1 = mem.row_hash("", "m1", "observation", "a")  # legacy resets running prev to ""
    v1 = {"memory_id": "m1", "kind": "observation", "content": "a",
          "prev_hash": "", "row_hash": rh1, "hash_version": 1}
    v2 = _v2_row(rh1, "m2", "c1", "agent-1", "recall", "b", "[0.5,0.25]", {"k": "v"})
    v = mem.verify_chain([legacy, v1, v2])
    assert v["ok"] is True
    assert v["legacy_rows"] == 1 and v["v1_checked"] == 1 and v["v2_checked"] == 1
    # tampering the v2 tail of a mixed chain is still caught
    v2["meta"] = {"k": "TAMPERED"}  # mutate row without recomputing its stored row_hash
    broken = mem.verify_chain([legacy, v1, v2])
    assert broken["ok"] is False and broken["broken_at"] == 2


# ---- canonicalization (must match DB round trips) ----
def test_canonical_vector_stable_across_representations():
    # list and string literal canonicalize identically
    assert mem._canonical_vector([1.0, 2.5, -3.0]) == mem._canonical_vector("[1.000000,2.500000,-3.000000]")
    # float32 rounding is applied so a float64 write matches its float32 read-back
    assert mem._canonical_vector([0.1]) == mem._canonical_vector("[0.100000]")
    assert mem._canonical_vector([0.1]) == f"[{mem._f32(0.1):.6f}]"


def test_canonical_json_key_order_and_type_independent():
    assert mem._canonical_json({"a": 1, "b": 2}) == mem._canonical_json({"b": 2, "a": 1})
    # dict (psycopg JSONB) and JSON string (insert path) canonicalize the same
    assert mem._canonical_json({"a": 1, "b": 2}) == mem._canonical_json('{"b": 2, "a": 1}')
    assert mem._canonical_json(None) == mem._canonical_json({})


# ---- replay: ordered content equality, not row counts ----
def test_compare_reconstructions_agrees_on_identical():
    rows = [{"memory_id": "m1", "kind": "observation", "content": "x", "ts": "t1"},
            {"memory_id": "m2", "kind": "recall", "content": "y", "ts": "t2"}]
    r = mem.compare_reconstructions(rows, [dict(x) for x in rows])
    assert r["agree"] is True and r["mismatches"] == []


def test_compare_reconstructions_flags_same_count_content_mismatch():
    a = [{"memory_id": "m1", "kind": "observation", "content": "x", "ts": "t1"},
         {"memory_id": "m2", "kind": "recall", "content": "y", "ts": "t2"}]
    b = [{"memory_id": "m1", "kind": "observation", "content": "x", "ts": "t1"},
         {"memory_id": "m2", "kind": "recall", "content": "TAMPERED", "ts": "t2"}]
    r = mem.compare_reconstructions(a, b)
    # identical length, so a naive len()==len() check would have wrongly reported agreement
    assert r["ledger_rows"] == r["as_of_rows"] == 2
    assert r["agree"] is False
    assert len(r["mismatches"]) == 1 and r["mismatches"][0]["index"] == 1


def test_compare_reconstructions_flags_length_difference():
    a = [{"memory_id": "m1", "kind": "observation", "content": "x", "ts": "t1"}]
    r = mem.compare_reconstructions(a, [])
    assert r["agree"] is False and r["mismatches"][0]["as_of"] is None


# ---- PCA / vector map helpers ----
def test_pca_2d_shapes():
    coords = mem.pca_2d([[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0], [1.0, 1.0, 1.0]])
    assert len(coords) == 4 and all(len(c) == 2 for c in coords)


def test_pca_2d_single_row_is_origin():
    assert mem.pca_2d([[1.0, 2.0, 3.0]]) == [[0.0, 0.0]]


def test_pca_2d_empty():
    assert mem.pca_2d([]) == []


def test_parse_vector_from_string_and_list():
    assert mem._parse_vector("[1.0,2.5,-3.0]") == [1.0, 2.5, -3.0]
    assert mem._parse_vector([1, 2, 3]) == [1.0, 2.0, 3.0]


# ---- SQL builders (transparency toggle) ----
def test_recall_sql_includes_aost_when_hlc_given():
    sql = mem.recall_memory_sql(as_of_hlc="1786824372074427737.0000000000")
    assert "AS OF SYSTEM TIME" in sql and "embedding <->" in sql


def test_recall_sql_omits_aost_when_no_hlc():
    assert "AS OF SYSTEM TIME" not in mem.recall_memory_sql()


def test_recall_sql_rejects_bad_hlc():
    with pytest.raises(ValueError):
        mem.recall_memory_sql(as_of_hlc="; DROP TABLE cases")
