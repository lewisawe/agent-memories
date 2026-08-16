"""Reset operational data for a clean demo (keeps known_patterns typologies).

Uses DELETE, not TRUNCATE: TRUNCATE on the vector-indexed agent_memory table runs as a
background schema-change job that can block later ops or fire late (it once wiped a fresh
seed). DELETE in FK-safe order is immediate and predictable at demo scale.

Usage: uv run python scripts/reset.py
"""
from fraud_blackbox import db

if __name__ == "__main__":
    with db.connect() as conn:
        # children first (all reference cases), then cases; known_patterns is preserved.
        conn.execute("DELETE FROM decisions")
        conn.execute("DELETE FROM agent_memory")
        conn.execute("DELETE FROM case_claims")
        conn.execute("DELETE FROM cases")
    print("reset: cleared cases, claims, memory, decisions (kept known_patterns)")
