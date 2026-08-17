"""HTTP API for the fraud-triage black box.

Runs locally with uvicorn and on AWS Lambda via Mangum (see handler at bottom).
Endpoints back the dashboard: case feed, triage, time-travel replay, and live recall.
"""
import asyncio
import logging
import os
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import agent, cases, config, db
from . import memory as mem

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("fraud-blackbox")

app = FastAPI(title="Fraud Triage Black Box",
              description="Agentic fraud/AML triage with an append-only memory ledger on CockroachDB.")

# CORS defaults to same-origin: the console is served from the same Function URL as the
# API, so no cross-origin grant is needed. To allow specific external origins (e.g. a
# separately hosted dashboard), set CORS_ALLOW_ORIGINS to a comma-separated list. A literal
# "*" is honored but should only be used for throwaway demos.
_cors_origins = [o.strip() for o in os.getenv("CORS_ALLOW_ORIGINS", "").split(",") if o.strip()]
if _cors_origins:
    app.add_middleware(CORSMiddleware, allow_origins=_cors_origins,
                       allow_methods=["*"], allow_headers=["*"])


# Best-effort per-IP rate limit (per instance). Both bounds are env-configurable; the
# defaults are deliberately modest for an unauthenticated public demo endpoint.
_RATE_MAX = int(os.getenv("RATE_LIMIT_MAX", "40"))          # requests per window
_RATE_WINDOW = float(os.getenv("RATE_LIMIT_WINDOW", "60"))  # seconds, per client IP
_hits: dict[str, deque] = defaultdict(deque)

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:"
    ),
}


def _rate_limited(ip: str) -> bool:
    now = time.time()
    dq = _hits[ip]
    while dq and dq[0] <= now - _RATE_WINDOW:
        dq.popleft()
    if len(dq) >= _RATE_MAX:
        return True
    dq.append(now)
    return False


@app.middleware("http")
async def guard_and_log(request: Request, call_next):
    started = time.perf_counter()
    # best-effort rate limit on state-changing API calls (endpoint is unauthenticated)
    if request.method == "POST" and request.url.path.startswith("/api/"):
        ip = request.client.host if request.client else "unknown"
        if _rate_limited(ip):
            return JSONResponse({"detail": "rate limit exceeded"}, status_code=429,
                                headers=_SECURITY_HEADERS)
    response = await call_next(request)
    for k, v in _SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    if request.url.path.startswith("/api/"):
        logger.info("%s %s -> %s %.0fms", request.method, request.url.path,
                    response.status_code, (time.perf_counter() - started) * 1000)
    return response

_here = Path(__file__).resolve()
_env_web = os.getenv("WEB_DIR")
_web_candidates = ([Path(_env_web)] if _env_web else []) + [_here.parents[2] / "web", _here.parents[1] / "web"]
WEB_DIR = next((p for p in _web_candidates if p.exists()), None)


class NewCase(BaseModel):
    description: str = Field(min_length=1, max_length=2000)
    amount: float | None = Field(default=None, ge=0, le=1e12)
    currency: str = Field(default="USD", max_length=8)
    customer_ref: str | None = Field(default=None, max_length=128)
    external_ref: str | None = Field(default=None, max_length=128)


class TriageReq(BaseModel):
    agent_id: str | None = Field(default=None, max_length=64)


class RecallReq(BaseModel):
    query: str = Field(min_length=1, max_length=2000)
    k: int = Field(default=5, ge=1, le=20)
    as_of_hlc: str | None = Field(default=None, max_length=64)


class NewPattern(BaseModel):
    label: str = Field(min_length=1, max_length=120)
    description: str = Field(min_length=1, max_length=1000)
    severity: str = Field(default="high", pattern="^(low|medium|high)$")


_bedrock_health_cache = {"ts": 0.0, "value": None}


def _bedrock_reachable() -> dict:
    """Best-effort Bedrock reachability check, cached 60s so health stays cheap.

    Skipped under test credentials so the offline suite never makes a network call.
    """
    if os.getenv("AWS_ACCESS_KEY_ID") == "testing":
        return {"reachable": None, "note": "skipped (test credentials)"}
    now = time.time()
    if _bedrock_health_cache["value"] is not None and now - _bedrock_health_cache["ts"] < 60:
        return _bedrock_health_cache["value"]
    try:
        from . import embeddings
        t = time.perf_counter()
        embeddings.embed("ping")
        val = {"reachable": True, "latency_ms": round((time.perf_counter() - t) * 1000, 1)}
    except Exception as e:  # noqa: BLE001
        val = {"reachable": False, "error": type(e).__name__}
    _bedrock_health_cache.update(ts=now, value=val)
    return val


@app.get("/api/health")
def health():
    import re
    latency_ms = db.db_latency_ms()
    m = re.search(r"(aws|gcp|azure)-[a-z0-9-]+", config.DATABASE_URL)
    region = m.group(0) if m else "cockroachdb cloud"
    bedrock = _bedrock_reachable()
    ok = latency_ms is not None and bedrock.get("reachable") is not False
    return {"ok": ok, "model": config.BEDROCK_MODEL_ID, "embed": config.EMBED_MODEL_ID,
            "db_latency_ms": latency_ms, "cluster_region": region, "bedrock": bedrock}


@app.get("/api/stats")
def stats():
    with db.connect() as conn:
        def c(sql):
            return conn.execute(sql).fetchone()[0]
        return {
            "cases": c("SELECT count(*) FROM cases"),
            "decided": c("SELECT count(*) FROM decisions"),
            "memories": c("SELECT count(*) FROM agent_memory"),
            "patterns": c("SELECT count(*) FROM known_patterns"),
            "flagged": c("SELECT count(*) FROM decisions WHERE action='flag'"),
            "escalated": c("SELECT count(*) FROM decisions WHERE action='escalate'"),
            "cleared": c("SELECT count(*) FROM decisions WHERE action='clear'"),
        }


@app.get("/api/cases")
def list_cases(limit: int = 50):
    return cases.list_cases(limit)


@app.post("/api/cases")
def create_case(body: NewCase):
    cid = cases.create_case(body.description, body.amount, body.currency,
                            body.external_ref, body.customer_ref)
    return {"case_id": cid}


@app.get("/api/cases/{case_id}")
def get_case(case_id: str):
    c = cases.get_case(case_id)
    if not c:
        raise HTTPException(404, "case not found")
    return c


@app.post("/api/cases/{case_id}/triage")
def triage(case_id: str, body: TriageReq):
    if not cases.get_case(case_id):
        raise HTTPException(404, "case not found")
    return agent.triage(case_id, body.agent_id)


@app.get("/api/cases/{case_id}/replay")
def replay(case_id: str):
    r = mem.replay_case(case_id)
    if not r.get("decided"):
        raise HTTPException(404, "no decision to replay for this case")
    return r


@app.get("/api/patterns")
def patterns():
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT pattern_id, label, description, severity FROM known_patterns ORDER BY severity DESC"
        ).fetchall()
    return [{"pattern_id": str(r[0]), "label": r[1], "description": r[2], "severity": r[3]}
            for r in rows]


@app.post("/api/patterns")
def create_pattern(body: NewPattern):
    """Add a known typology at runtime. Newly added typologies are what a counterfactual
    replay compares against, so this is what lets a past decision's replay actually flip."""
    pid = mem.add_known_pattern(body.label, body.description, body.severity)
    return {"pattern_id": pid}


@app.post("/api/warm")
def warm():
    """Warm the DB pool and the Bedrock embedding path so the first real triage is fast.

    Called from the console on load to hide cold-start latency during a live demo.
    """
    result = {"db_latency_ms": db.db_latency_ms(), "bedrock": _bedrock_reachable()}
    return result


@app.get("/api/decisions")
def decisions(limit: int = 50):
    """Immutable decision ledger, each linked to the top typology it recalled."""
    with db.connect() as conn:
        labels = {str(r[0]): r[1] for r in
                  conn.execute("SELECT pattern_id, label FROM known_patterns").fetchall()}
        rows = conn.execute(
            "SELECT d.decision_id, d.case_id, c.description, c.amount, d.action, d.confidence, "
            "       d.recalled_ids, d.snapshot_hlc, d.decided_at "
            "FROM decisions d JOIN cases c ON c.case_id = d.case_id "
            "ORDER BY d.decided_at DESC LIMIT %s", (limit,)).fetchall()
    out = []
    for r in rows:
        top = next((labels[i] for i in (r[6] or []) if i in labels), None)
        out.append({"decision_id": str(r[0]), "case_id": str(r[1]), "description": r[2],
                    "amount": float(r[3]) if r[3] is not None else None,
                    "action": r[4], "confidence": r[5], "top_typology": top,
                    "snapshot_hlc": str(r[7]), "decided_at": r[8].isoformat()})
    return out


@app.post("/api/recall")
def recall(body: RecallReq):
    """Live semantic recall, optionally as of a past timestamp (time-travel)."""
    return {"as_of_hlc": body.as_of_hlc,
            "patterns": mem.recall_patterns(body.query, k=3),
            "memories": mem.recall_memory(body.query, k=body.k, as_of_hlc=body.as_of_hlc),
            "sql": {
                "patterns": mem.recall_patterns_sql(body.as_of_hlc),
                "memories": mem.recall_memory_sql(body.as_of_hlc),
            }}


@app.get("/api/cases/{case_id}/counterfactual")
def counterfactual(case_id: str):
    """Would a typology added after the decision change the recall (and maybe the outcome)?"""
    r = mem.counterfactual(case_id)
    if not r.get("decided"):
        raise HTTPException(404, "no decision to run a counterfactual against")
    return r


@app.get("/api/integrity")
def integrity(case_id: str | None = None):
    """Verify the tamper-evident hash chain over the append-only memory ledger."""
    return mem.verify_integrity(case_id)


@app.get("/api/vectormap")
def vectormap(memory_limit: int = 80):
    """2D PCA projection of typology + memory embeddings for the semantic-space view."""
    memory_limit = max(1, min(memory_limit, 400))
    return mem.vector_map(memory_limit)


@app.get("/api/stream/decisions")
async def stream_decisions(request: Request):
    """Live audit wire: stream decisions as they commit as Server-Sent Events.

    Backed by an incremental scan of the append-only decisions table. SSE is delivered end
    to end when the app runs under local Uvicorn. On AWS Lambda via Mangum the response is
    buffered rather than streamed, so the console detects that and falls back to
    near-real-time polling of /api/decisions.
    """
    async def event_gen():
        last_seen = None
        # prime with the most recent decision timestamp so we only emit new commits
        try:
            with db.connect() as conn:
                row = conn.execute("SELECT max(decided_at) FROM decisions").fetchone()
                last_seen = row[0] if row else None
        except Exception:  # noqa: BLE001
            pass
        yield "event: ready\ndata: {}\n\n"
        while True:
            if await request.is_disconnected():
                break
            try:
                with db.connect() as conn:
                    if last_seen is None:
                        rows = conn.execute(
                            "SELECT d.decision_id, d.case_id, c.description, d.action, "
                            "d.confidence, d.snapshot_hlc, d.decided_at "
                            "FROM decisions d JOIN cases c ON c.case_id=d.case_id "
                            "ORDER BY d.decided_at DESC LIMIT 1").fetchall()
                    else:
                        rows = conn.execute(
                            "SELECT d.decision_id, d.case_id, c.description, d.action, "
                            "d.confidence, d.snapshot_hlc, d.decided_at "
                            "FROM decisions d JOIN cases c ON c.case_id=d.case_id "
                            "WHERE d.decided_at > %s ORDER BY d.decided_at", (last_seen,)).fetchall()
                for r in rows:
                    last_seen = r[6] if last_seen is None or r[6] > last_seen else last_seen
                    import json as _json
                    payload = _json.dumps({
                        "decision_id": str(r[0]), "case_id": str(r[1]),
                        "description": r[2], "action": r[3], "confidence": r[4],
                        "snapshot_hlc": str(r[5]), "decided_at": r[6].isoformat()})
                    yield f"event: decision\ndata: {payload}\n\n"
            except Exception:  # noqa: BLE001
                yield "event: error\ndata: {}\n\n"
            yield ": keep-alive\n\n"
            await asyncio.sleep(2.0)

    return StreamingResponse(event_gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ---- static: landing page at /, product console at /app ----
if WEB_DIR is not None:
    @app.get("/")
    def landing():
        page = WEB_DIR / "landing.html"
        return FileResponse(page if page.exists() else WEB_DIR / "index.html")

    @app.get("/app")
    def console():
        return FileResponse(WEB_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


# ---- AWS Lambda handler ----
try:
    from mangum import Mangum
    handler = Mangum(app)
except ImportError:  # pragma: no cover
    handler = None
