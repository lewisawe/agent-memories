"""Seed synthetic typologies and demo cases.

Usage:
  uv run python scripts/seed.py --patterns          # ensure typologies exist
  uv run python scripts/seed.py --cases             # create demo cases (no triage)
  uv run python scripts/seed.py --cases --triage    # create + triage each case
"""
import argparse

from fraud_blackbox import agent, cases, db
from fraud_blackbox import memory as mem

PATTERNS = [
    ("Structuring / smurfing", "Multiple transactions kept just under the $10,000 reporting threshold to avoid CTR filing.", "high"),
    ("Rapid movement of funds", "Funds deposited and almost immediately transferred out, layering to obscure origin.", "high"),
    ("Impossible travel card use", "Same card used in geographically distant locations within an implausible time window.", "medium"),
    ("Dormant account reactivation", "Long-dormant account suddenly sees large unexpected inflows or crypto payouts.", "medium"),
    ("New payee large payment", "A newly added payee immediately receives a large or threshold-adjacent payment.", "medium"),
    ("Round-tripping", "Money sent to a counterparty and returned through intermediaries to fabricate legitimate activity.", "high"),
    ("Sanctioned jurisdiction exposure", "Payments routed to or from entities in sanctioned or high-risk jurisdictions.", "high"),
    ("Mule account funnel", "Many small inbound transfers from unrelated senders consolidated then withdrawn.", "high"),
    ("Normal payroll spending", "Regular salary deposit followed by routine retail spending consistent with history.", "low"),
    ("Recurring subscription", "Small, regular, identical charges to an established merchant.", "low"),
]

CASES = [
    ("Customer wired $9,500 to a newly opened offshore account, just under the $10,000 CTR threshold.", 9500),
    ("Five deposits of $1,900 each made at different branches within three hours, then a same-day withdrawal.", 9500),
    ("Debit card used in Lagos and then Toronto 18 minutes apart for card-present purchases.", 420),
    ("Account dormant for 4 years suddenly received a $60,000 payout from a crypto exchange.", 60000),
    ("New payee added at 11pm and immediately paid $9,800; payee is a personal account in another country.", 9800),
    ("$250,000 sent to a supplier and $240,000 returned two days later via three intermediary firms.", 250000),
    ("Payment routed through a correspondent bank in a sanctioned jurisdiction flagged by screening.", 88000),
    ("Twelve unrelated senders deposited $300-$700 each into one account; balance withdrawn as cash next morning.", 6200),
    ("Bi-weekly salary deposit of $3,200 followed by grocery, fuel, and utility payments.", 3200),
    ("Monthly $14.99 streaming subscription charge to an established merchant.", 14.99),
    ("Wholesale customer paid a $47,000 invoice matching prior order history and contract terms.", 47000),
    ("Wire of $9,750 to a family member abroad; customer has sent similar remittances for years.", 9750),
    ("Customer split $28,000 into four wires of ~$7,000 each to a newly added offshore payee.", 28000),
]


def seed_patterns():
    with db.connect() as conn:
        existing = {r[0] for r in conn.execute("SELECT label FROM known_patterns").fetchall()}
    added = 0
    for label, desc, sev in PATTERNS:
        if label not in existing:
            mem.add_known_pattern(label, desc, sev)
            added += 1
    print(f"patterns: {added} added, {len(existing)} already present")


def seed_cases(triage: bool):
    ids = []
    for desc, amt in CASES:
        cid = cases.create_case(description=desc, amount=amt)
        ids.append(cid)
    print(f"cases: created {len(ids)}")
    if triage:
        for i, cid in enumerate(ids):
            r = agent.triage(cid, agent_id="agent-seed")
            print(f"  [{i+1}/{len(ids)}] {r.get('action','?'):9} conf={r.get('confidence')}  {CASES[i][0][:60]}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--patterns", action="store_true")
    ap.add_argument("--cases", action="store_true")
    ap.add_argument("--triage", action="store_true")
    args = ap.parse_args()
    if not (args.patterns or args.cases):
        args.patterns = args.cases = True
    if args.patterns:
        seed_patterns()
    if args.cases:
        seed_cases(args.triage)
    print("done")
