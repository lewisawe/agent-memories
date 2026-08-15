"""Failover / resilience demo: durable agent memory on CockroachDB.

Simulates an agent that crashes mid-task (after recalling, before deciding), then shows:
  1. the partial memory it wrote is DURABLE (still in the ledger),
  2. no half-finished decision was fabricated (state is CONSISTENT), and
  3. a second agent RESUMES from the durable memory and finalizes the case,
     with no duplicate report, because the decision is written exactly once.

CockroachDB keeps this memory available through node and region failure automatically;
here we prove the application-level guarantee that nothing is lost or corrupted when the
agent process dies.

Run: uv run python scripts/failover_demo.py
"""
from fraud_blackbox import agent, cases, claims, db
from fraud_blackbox import memory as mem


def case_state(case_id: str) -> dict:
    with db.connect() as conn:
        m = conn.execute("SELECT count(*) FROM agent_memory WHERE case_id=%s", (case_id,)).fetchone()[0]
        d = conn.execute("SELECT count(*) FROM decisions WHERE case_id=%s", (case_id,)).fetchone()[0]
        s = conn.execute("SELECT status FROM cases WHERE case_id=%s", (case_id,)).fetchone()[0]
    return {"memories": m, "decisions": d, "status": s}


def crash_midway(case_id: str, agent_id: str):
    """Do real work (claim, observe, recall) then die before deciding."""
    claim = claims.claim_case(case_id, agent_id)
    assert claim["won"], "could not claim case"
    case = cases.get_case(case_id)
    mem.write_memory(agent_id, "observation", case["description"], case_id=case_id)
    patterns = mem.recall_patterns(case["description"], k=3)
    mem.write_memory(agent_id, "recall",
                     "Recalled " + "; ".join(p["label"] for p in patterns),
                     case_id=case_id, meta={"patterns": patterns})
    raise RuntimeError("simulated agent crash before writing the decision")


def main():
    print("== failover / durable-memory demo ==")
    cid = cases.create_case(
        description="Customer structured $9,400 across two same-day wires to a new payee.",
        amount=9400)
    print(f"case: {cid}")

    print("\n[1] agent-A works, then crashes mid-task")
    try:
        crash_midway(cid, "agent-A")
    except RuntimeError as e:
        print(f"    agent-A crashed: {e}")

    st = case_state(cid)
    print(f"\n[2] state after crash: {st}")
    assert st["memories"] == 2 and st["decisions"] == 0 and st["status"] == "claimed", "unexpected state"
    print("    durable: the 2 memory rows agent-A wrote survived the crash")
    print("    consistent: 0 decisions — no half-finished report was fabricated")

    print("\n[3] agent-B resumes from the durable memory and finalizes")
    res = agent.resume_triage(cid, "agent-B")
    print(f"    resumed={res['resumed']} action={res['action']} conf={res.get('confidence')}")

    st = case_state(cid)
    print(f"\n[4] final state: {st}")
    replay = mem.replay_case(cid)
    print(f"    replay agree={replay['reconstructions_agree']} "
          f"ledger_rows={len(replay['ledger_at_decision'])}")
    assert st["decisions"] == 1 and st["status"] == "decided", "recovery did not finalize exactly one decision"
    print("    exactly one decision written — recovered with no duplicate report")
    print("\nFAILOVER DEMO PASSED")


if __name__ == "__main__":
    main()
