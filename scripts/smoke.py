"""End-to-end smoke test against the real cluster + Bedrock.

Run: uv run python scripts/smoke.py
Covers: pattern seeding, full triage loop (Nova), time-travel replay, and the
serializable concurrent-claim guarantee (many agents, one winner).
"""
import concurrent.futures as cf

from fraud_blackbox import agent, cases, claims
from fraud_blackbox import memory as mem

PATTERNS = [
    ("Structuring / smurfing", "Multiple transactions kept just under the $10,000 reporting threshold to avoid CTR filing.", "high"),
    ("Rapid movement of funds", "Funds deposited and almost immediately transferred out, layering to obscure origin.", "high"),
    ("Impossible travel card use", "Same card used in geographically distant locations within an implausible time window.", "medium"),
    ("Dormant account reactivation", "Long-dormant account suddenly sees large unexpected inflows or crypto payouts.", "medium"),
    ("New payee large payment", "A newly added payee immediately receives a large or threshold-adjacent payment.", "medium"),
    ("Normal payroll spending", "Regular salary deposit followed by routine retail spending consistent with history.", "low"),
]


def ensure_patterns():
    existing = 0
    from fraud_blackbox import db
    with db.connect() as conn:
        existing = conn.execute("SELECT count(*) FROM known_patterns").fetchone()[0]
    if existing >= len(PATTERNS):
        print(f"  known_patterns already seeded ({existing})")
        return
    for label, desc, sev in PATTERNS:
        mem.add_known_pattern(label, desc, sev)
    print(f"  seeded {len(PATTERNS)} known patterns")


def test_triage_and_replay():
    print("\n[1] triage + replay")
    cid = cases.create_case(
        description="Customer split a $28,000 payment into four wires of ~$7,000 each "
                    "to a newly added offshore payee over two days.",
        amount=7000, customer_ref="CUST-1001", external_ref="ALERT-9001")
    result = agent.triage(cid, agent_id="agent-primary")
    print(f"  decision: {result['action']} (conf {result.get('confidence')})")
    print(f"  rationale: {result['rationale'][:140]}...")
    top = result["recalled"]["patterns"][0] if result["recalled"]["patterns"] else None
    print(f"  top recalled typology: {top['label'] if top else 'none'}")

    replay = mem.replay_case(cid)
    print(f"  replay decided={replay['decided']} "
          f"ledger_rows={len(replay['ledger_at_decision'])} "
          f"as_of_rows={len(replay['as_of_snapshot'])} "
          f"agree={replay['reconstructions_agree']}")
    assert replay["decided"] and replay["reconstructions_agree"], "replay mismatch"
    return cid


def test_concurrent_claim():
    print("\n[2] concurrent claim (serializable single-winner)")
    cid = cases.create_case(description="Concurrency probe case", amount=1)
    N = 12
    with cf.ThreadPoolExecutor(max_workers=N) as ex:
        results = list(ex.map(lambda i: claims.claim_case(cid, f"agent-{i}"), range(N)))
    winners = [r for r in results if r["won"]]
    print(f"  {N} agents raced; winners={len(winners)}; owner={winners[0]['owner'] if winners else None}")
    assert len(winners) == 1, f"expected exactly 1 winner, got {len(winners)}"
    print("  PASS: exactly one agent claimed the case")


if __name__ == "__main__":
    print("== smoke test ==")
    ensure_patterns()
    test_triage_and_replay()
    test_concurrent_claim()
    print("\nALL SMOKE TESTS PASSED")
