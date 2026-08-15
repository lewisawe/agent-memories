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
