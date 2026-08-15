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
