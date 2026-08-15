"""Reset operational data for a clean demo (keeps known_patterns typologies).

Usage: uv run python scripts/reset.py
"""
from fraud_blackbox import db

if __name__ == "__main__":
    with db.connect() as conn:
        # TRUNCATE cases cascades to case_claims, agent_memory, decisions via FKs.
        conn.execute("TRUNCATE cases CASCADE")
    print("reset: cleared cases, claims, memory, decisions (kept known_patterns)")
