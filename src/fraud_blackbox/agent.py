"""The fraud-triage agent loop, backed by Amazon Bedrock (Nova) via the Converse API.

Flow per case:
  1. claim the case (serializable; no double-processing)
  2. record an observation of the case in the append-only ledger
  3. recall similar known typologies + prior case memories (vector search)
  4. ask the model for a decision (flag | clear | escalate) with a rationale
  5. capture the cluster logical timestamp, then append rationale + decision memory
  6. write an immutable decision row referencing the exact memories it recalled
Everything the agent "knew" is in the ledger, so any decision can be replayed later.
"""
import json
import json
import uuid

from . import claims, config, db
from . import memory as mem
from .cases import get_case

_bedrock = config.boto3_session().client("bedrock-runtime", region_name=config.AWS_REGION)

_SYSTEM = (
    "You are a financial-crime (AML) triage analyst. Given a transaction alert and recalled "
    "context (known suspicious-activity typologies and prior similar cases), decide an action "
    "and record it with the record_decision tool. flag = suspicious, file for review; "
    "escalate = high-risk, urgent human review; clear = benign. Cite the recalled typologies "
    "or prior cases that drove your decision in the rationale."
)

_DECISION_TOOL = {
    "toolSpec": {
        "name": "record_decision",
        "description": "Record the triage decision for the alert.",
        "inputSchema": {"json": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["flag", "clear", "escalate"],
                            "description": "flag=suspicious file for review; escalate=high-risk urgent human review; clear=benign"},
                "confidence": {"type": "number", "description": "0.0 to 1.0"},
                "rationale": {"type": "string",
                              "description": "one paragraph citing which recalled typologies/cases drove the decision"},
            },
            "required": ["action", "confidence", "rationale"],
        }},
    }
}


def _decide(prompt: str, model_id: str | None = None) -> dict:
    """Ask the model for a decision via forced tool-use (guaranteed structured output)."""
    resp = config.invoke_with_retry(lambda: _bedrock.converse(
        modelId=model_id or config.BEDROCK_MODEL_ID,
        system=[{"text": _SYSTEM}],
        messages=[{"role": "user", "content": [{"text": prompt}]}],
        inferenceConfig={"maxTokens": 800, "temperature": 0.2},
        toolConfig={"tools": [_DECISION_TOOL],
                    "toolChoice": {"tool": {"name": "record_decision"}}},
    ))
    for block in resp["output"]["message"]["content"]:
        if "toolUse" in block:
            d = block["toolUse"]["input"]
            if d.get("action") not in ("flag", "clear", "escalate"):
                d["action"] = "escalate"
            try:
                d["confidence"] = float(d.get("confidence", 0.0))
            except (TypeError, ValueError):
                d["confidence"] = 0.0
            d.setdefault("rationale", "No rationale returned.")
            return d
    # extremely unlikely with forced tool choice; escalate for safety
    return {"action": "escalate", "confidence": 0.0,
            "rationale": "Model returned no structured decision; escalating for human review."}


def _build_prompt(case: dict, patterns: list[dict], prior: list[dict],
                  precedents: list[dict]) -> str:
    lines = [f"ALERT: {case['description']}"]
    if case.get("amount") is not None:
        lines.append(f"Amount: {case['amount']} {case.get('currency', 'USD')}")
    lines.append("\nRecalled known typologies (nearest first):")
    for p in patterns:
        lines.append(f"  - [{p['severity']}] {p['label']}: {p['description']} "
                     f"(distance {p['distance']:.3f})")
    if precedents:
        lines.append("\nYour prior decisions on similar cases (memory compounds, decide consistently):")
        for pc in precedents:
            lines.append(f"  - you {pc['action'].upper()}ED a similar case (distance {pc['distance']:.3f}): "
                         f"{pc['description'][:120]}")
    if prior:
        lines.append("\nRecalled prior case memories:")
        for r in prior:
            lines.append(f"  - ({r['kind']}) {r['content'][:160]} (distance {r['distance']:.3f})")
    lines.append("\nDecide now. STRICT JSON only.")
    return "\n".join(lines)


def triage(case_id: str, agent_id: str | None = None) -> dict:
    agent_id = agent_id or f"agent-{uuid.uuid4().hex[:6]}"

    claim = claims.claim_case(case_id, agent_id)
    if not claim["won"]:
        return {"case_id": case_id, "claimed": False, "owner": claim["owner"],
                "note": "another agent owns this case; skipping to avoid double-processing"}

    case = get_case(case_id)
    if not case:
        raise ValueError(f"case {case_id} not found")

    # 2. observe
    mem.write_memory(agent_id, "observation", case["description"], case_id=case_id,
                     meta={"amount": case.get("amount"), "currency": case.get("currency")})

    result = _recall_decide_record(case, agent_id)
    result.update({"claimed": True})
    return result


def _recall_decide_record(case: dict, agent_id: str, recovered: bool = False) -> dict:
    """Recall context, ask the model, and append an immutable decision. Shared by the
    normal triage path and the crash-recovery path."""
    case_id = case["case_id"]
    query = case["description"]
    patterns = mem.recall_patterns(query, k=3)
    prior = mem.recall_memory(query, k=4, exclude_case=case_id)
    precedents = mem.recall_prior_decisions(query, k=3, exclude_case=case_id)
    recalled_ids = [p["pattern_id"] for p in patterns] + [r["memory_id"] for r in prior]

    # memory compounds: name the typologies AND cite prior decisions on similar cases,
    # written into the append-only ledger so the compounding is visible on replay.
    typ_line = ("Recalled " + "; ".join(p["label"] for p in patterns)) if patterns \
        else "No matching typologies recalled."
    prec_line = ""
    if precedents:
        prec_line = " | Precedents: " + "; ".join(
            f"{pc['action']}ed a similar case (dist {pc['distance']:.3f})" for pc in precedents)
    mem.write_memory(agent_id, "recall", typ_line + prec_line,
                     case_id=case_id,
                     meta={"patterns": patterns, "prior": prior, "precedents": precedents})

    decision = _decide(_build_prompt(case, patterns, prior, precedents))

    mem.write_memory(agent_id, "rationale", decision["rationale"], case_id=case_id)
    mem.write_memory(agent_id, "decision",
                     f"action={decision['action']} confidence={decision.get('confidence')}",
                     case_id=case_id, meta={"action": decision["action"], "recovered": recovered})
    snapshot_hlc = db.now_hlc()

    did = str(uuid.uuid4())
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO decisions (decision_id, case_id, agent_id, action, rationale, "
            "confidence, snapshot_hlc, recalled_ids, model_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (did, case_id, agent_id, decision["action"], decision["rationale"],
             float(decision.get("confidence") or 0.0), snapshot_hlc,
             json.dumps(recalled_ids), config.BEDROCK_MODEL_ID),
        )
        conn.execute("UPDATE cases SET status = 'decided' WHERE case_id = %s", (case_id,))

    return {"case_id": case_id, "agent_id": agent_id, "decision_id": did,
            "action": decision["action"], "confidence": decision.get("confidence"),
            "rationale": decision["rationale"], "snapshot_hlc": snapshot_hlc,
            "recovered": recovered,
            "recalled": {"patterns": patterns, "prior": prior, "precedents": precedents}}


def resume_triage(case_id: str, agent_id: str | None = None) -> dict:
    """Recover a case that was claimed but never decided (e.g. the original agent crashed).

    The partial memory is already durable in CockroachDB, so a new agent picks up the
    case and finalizes it. No claim is re-taken: the case is already owned, and there is
    no decision yet, so completing it cannot produce a duplicate report.
    """
    agent_id = agent_id or f"recovery-{uuid.uuid4().hex[:6]}"
    case = get_case(case_id)
    if not case:
        raise ValueError(f"case {case_id} not found")
    with db.connect() as conn:
        already = conn.execute("SELECT count(*) FROM decisions WHERE case_id = %s", (case_id,)).fetchone()[0]
    if already:
        return {"case_id": case_id, "resumed": False, "note": "already decided; nothing to recover"}
    result = _recall_decide_record(case, agent_id, recovered=True)
    result.update({"resumed": True})
    return result
