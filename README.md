# Fraud Triage Black Box

An AI fraud/AML triage agent whose entire memory is an append-only ledger on CockroachDB.
Every decision it makes can be replayed exactly: the same alert, the same recalled
context, and the same reasoning it had at the moment it decided. Built for the CockroachDB
x AWS "Build with Agentic Memory" hackathon.

## The problem

Automated financial-crime decisions are subject to audit. Months after an agent flags or
clears a transaction, a regulator can ask "why?" and the firm must reconstruct exactly what
the system knew at that instant. Most agent stacks cannot answer this: their memory is a
vector store that drifts out of sync with the operational database, mutable rows overwrite
history, and there is no consistent point-in-time view. If the memory layer is also down or
inconsistent, the agent stops or, worse, acts twice.

## What it does

For each incoming alert the agent:

1. **Claims** the case in a serializable transaction, so no two agents ever process the
   same case or file a duplicate suspicious-activity report.
2. **Observes** the alert and writes it to the append-only memory ledger.
3. **Recalls** semantically similar known typologies and prior case memories using
   CockroachDB's distributed vector index.
4. **Decides** flag / clear / escalate via Amazon Bedrock (Nova Pro), recording a rationale.
5. **Records** an immutable decision with the cluster logical timestamp it saw.

Because memory, vectors, and coordination all live in one strongly consistent store, any
past decision can be replayed with a single query, and the replay is provably faithful.

## Why CockroachDB is the memory layer

This is the part a Pinecone-plus-Postgres stack cannot do:

- **One consistent store for vectors, state, and coordination.** No drift between what the
  agent "remembers" semantically and what actually happened transactionally.
- **Native point-in-time replay.** `AS OF SYSTEM TIME` reconstructs the exact memory at any
  past instant, vectors included, in one SQL statement.
- **Serializable correctness under concurrency.** The claim guarantee is the database's, not
  application glue.
- **Always-on durability.** Committed memory survives node and region failure with no data
  loss, so the agent never loses context.

## Standout capabilities

Built on top of the ledger, each visible in the product console:

- **Memory that compounds.** On every alert the agent recalls its own prior decisions on
  semantically similar cases and cites them, so repeated patterns get consistent treatment.
  The precedents are written into the append-only ledger and shown on replay
  (`recall_prior_decisions` in `memory.py`).
- **Tamper-evident ledger.** Each memory row carries a per-case hash chain. New rows use v2,
  `sha256(prev_hash | memory_id | case_id | agent_id | kind | content | embedding | meta)`,
  so the recalled vector and metadata are bound too, not just the text. A single "Verify
  integrity" call walks each chain and proves no row was altered, reordered, or deleted, and
  reports the count verified under v2, under legacy v1 (which protects only
  `memory_id | kind | content`), and any pre-chain rows that predate hashing
  (`verify_integrity`, `/api/integrity`).
- **Counterfactual replay.** Compares the typologies recalled at the decision snapshot
  (`AS OF SYSTEM TIME`) against today's, and reports whether a newly-added typology would
  change the outcome, without mutating any history (`/api/cases/{id}/counterfactual`). Add a
  typology from the console (`POST /api/patterns`) and replay to watch a past decision's
  recall shift.
- **Semantic memory map.** Server-side PCA over the `VECTOR(256)` embeddings projects
  typologies and memory rows to 2D so you can see the clusters the agent recalls by
  (`/api/vectormap`).
- **Live audit feed.** Committed decisions stream to an auditor from an incremental scan of
  the append-only `decisions` table (`/api/stream/decisions`). Under local Uvicorn the
  transport is Server-Sent Events end to end; on AWS Lambda via Mangum the response is
  buffered, so the console detects that and falls back to near-real-time polling of
  `/api/decisions`. Either way the auditor sees new commits within seconds.
- **Query transparency.** A toggle reveals the exact CockroachDB SQL (the `embedding <->`
  recall and the `AS OF SYSTEM TIME` replay) behind each panel.

### Also in the console

- **Agent swarm.** Launch a fleet of agents against a batch of fresh alerts at once. Each
  claims its own case in a serializable transaction and triages independently, shown on a
  live board, so you can watch concurrent memory stay consistent with no double-processing.
- **SAR draft export.** Turn a flagged or escalated decision into a downloadable Suspicious
  Activity Report carrying its full memory trail and the replay snapshot HLC.
- **Command palette (⌘K).** Semantic search across the whole memory ledger to jump to any
  case, powered by the same `embedding <->` vector recall.
- **Guided demo mode.** A one-button scripted walkthrough (overview → vector map → replay →
  integrity → concurrency race → live feed) that de-risks the live demo.
- **Resilient by default.** Bedrock calls retry with exponential backoff on throttling, and
  the health check probes both the database and Bedrock so the status pill flags an outage
  before a decision fails. The console warms the DB pool and model path on load
  (`POST /api/warm`) to hide cold-start latency during a live demo.

## CockroachDB tools used (the 2 required tools)

The two required CockroachDB tools for this hackathon are used as follows:

- **Tool 1 — Distributed Vector Indexing.** `known_patterns.embedding` and
  `agent_memory.embedding` are `VECTOR(256)` columns with vector indexes. The agent recalls
  typologies and prior memories with `embedding <-> $query` similarity search
  (`src/fraud_blackbox/memory.py`). The same operator works under `AS OF SYSTEM TIME`, which
  is what makes faithful replay of "what did it recall then" possible (proven in
  `poc/vector_time_travel.py`).
- **Tool 2 — Cloud Managed MCP Server.** A compliance auditor connects Claude Code / Cursor
  / VS Code / Kiro CLI to `https://cockroachlabs.cloud/mcp` and queries the same
  `agent_memory` and `decisions` tables in natural language. The agent *writes* the ledger;
  the auditor *reads* it back through MCP. The server offers write tools too, so the auditor
  connection is constrained to reads by approving only the OAuth read scope, or by disabling
  `create_database` / `create_table` / `insert_rows` in the client config. The service account
  needs Cluster Operator or Cluster Admin; Cluster Developer cannot run queries. Config and
  auditor prompts: [`mcp/README.md`](mcp/README.md),
  [`.cursor/mcp.json.example`](.cursor/mcp.json.example).

## AWS services used

- **Amazon Bedrock.** Nova Pro (`us.amazon.nova-pro-v1:0`) makes the triage decision via the
  Converse API with forced tool-use for guaranteed structured output. Titan Text Embeddings
  v2 generates the 256-dim vectors stored in CockroachDB. Nova Lite is used for bulk
  synthetic data generation. See `src/fraud_blackbox/agent.py` and `embeddings.py`.
- **AWS Lambda.** The FastAPI app runs as a container-image Lambda (via Mangum) behind a
  public Function URL. See `deploy/`.
- **Amazon ECR.** Hosts the Lambda container image.

## Architecture

```mermaid
flowchart LR
  subgraph AWS
    UI[Dashboard] -->|REST + live feed| API[FastAPI on Lambda]
    API -->|Converse: Nova Pro| BR[Amazon Bedrock]
    API -->|Titan embeddings| BR
  end
  subgraph CockroachDB Cloud
    MEM[(agent_memory\nappend-only + VECTOR + hash chain)]
    DEC[(decisions\nappend-only + snapshot_hlc)]
    CLM[(case_claims\nserializable)]
    PAT[(known_patterns\nVECTOR index)]
  end
  API -->|serializable claim| CLM
  API -->|write / recall / replay / integrity / PCA| MEM
  API -->|recall / counterfactual| PAT
  API -->|record / replay| DEC
  DEC -->|incremental scan| API
  API -->|live audit feed: SSE local / polling on Lambda| UI
  Auditor[Auditor: Claude/Cursor] -->|MCP select_query| MEM
  Auditor -->|MCP AS OF SYSTEM TIME| DEC
```

## The three proofs

Each is a runnable script that executes against the real cluster and Bedrock.

- **Time-travel replay** (`poc/vector_time_travel.py`): vector similarity search combined
  with `AS OF SYSTEM TIME` returns only the memory that existed at the snapshot. Replay
  checks the two reconstructions for ordered, element-wise content equality (memory_id,
  kind, content, ts at each position), not just matching row counts, so recall is
  reconstructed faithfully.
- **Serializable concurrency** (`scripts/smoke.py`): 12 agents race for one case; exactly one
  wins, so no duplicate report is filed.
- **Failover / durable memory** (`scripts/failover_demo.py`): an agent crashes mid-task; its
  partial memory survives, no half-finished decision is fabricated, and a second agent
  resumes from the durable memory and finalizes exactly one decision.

## Run locally

Prerequisites: Python 3.13+, [uv](https://docs.astral.sh/uv/), a CockroachDB Cloud cluster,
and AWS credentials with Bedrock access (Nova + Titan).

```bash
cp .env.example .env        # fill in your CockroachDB URL; set AWS_PROFILE/region
uv sync
DBURL=$(grep -m1 '^postgresql' .env); psql "$DBURL" -f db/schema.sql   # create schema
AWS_PROFILE=<profile> PYTHONPATH=src uv run python scripts/seed.py --patterns --cases --triage
AWS_PROFILE=<profile> PYTHONPATH=src uv run uvicorn fraud_blackbox.api:app --port 8080
# open http://localhost:8080
```

Run the proofs:

```bash
AWS_PROFILE=<profile> PYTHONPATH=src uv run python poc/vector_time_travel.py
AWS_PROFILE=<profile> PYTHONPATH=src uv run python scripts/smoke.py
AWS_PROFILE=<profile> PYTHONPATH=src uv run python scripts/failover_demo.py
```

## Deploy

```bash
AWS_PROFILE=<profile> AWS_REGION=us-east-1 bash deploy/deploy.sh
```

Builds the image (buildx with `oci-mediatypes=false`, required for Lambda), pushes to ECR,
creates the execution role and function, and prints the public Function URL.

## Project layout

```
db/schema.sql                append-only ledger (+ tamper-evident hash chain) + vector indexes + serializable claims
src/fraud_blackbox/
  config.py                  env config, Lambda-safe boto3 session, TLS certs, Bedrock retry/backoff
  db.py                      connections + serializable retry + cluster_logical_timestamp
  embeddings.py              Titan embeddings (retry-wrapped)
  memory.py                  write + hash chain, recall (vector), prior-decision recall (compounding),
                             replay (AS OF SYSTEM TIME + ledger), counterfactual, integrity, PCA map
  claims.py                  serializable single-winner case claim
  cases.py                   case ingestion
  agent.py                   Nova triage loop (cites precedents) + crash-recovery resume
  api.py                     FastAPI + Mangum handler, serves the dashboard, SSE decision stream
web/landing.html             marketing/explainer home page (served at /)
web/index.html               product console (served at /app): Overview, Triage console,
                             Audit & replay, Typologies, Vector map, Live audit feed, Agent swarm
poc/ , scripts/              the three proofs, seeding, reset
deploy/                      Dockerfile, deploy.sh, bundled CA cert
mcp/README.md                auditor read-path via the Cloud Managed MCP Server
```

## Security notes

This is a hackathon demo. Two deliberate simplifications you would change for production:

- The Lambda **Function URL is public and unauthenticated** so judges can reach it with no
  setup. Anyone with the URL can trigger triage (which calls Bedrock and writes to the
  ledger), so the deploy script requests reserved concurrency (`RESERVED_CONCURRENCY`, default
  5) when the account quota leaves AWS's required 10 unreserved executions. On small accounts
  with a total quota of 10, that account-wide quota is already the fan-out ceiling and the
  script skips the illegal reservation. The API also applies a best-effort per-IP rate limit.
  For real use put it behind authentication (IAM, Cognito, or API Gateway with an authorizer).
- The database URL, including its password, is stored as a **Lambda environment variable**.
  Use AWS Secrets Manager and a KMS key instead.

CORS defaults to same-origin (the console is served from the same Function URL); set
`CORS_ALLOW_ORIGINS` to a comma-separated allowlist only if you host the dashboard
elsewhere. The rate limit is tunable via `RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW`. The MCP
auditor path is constrained to reads by client-side tool restrictions or an OAuth read scope
(see [`mcp/README.md`](mcp/README.md)), the AOST timestamp is validated before it is used in a
query, and the agent's decision output is constrained by a tool schema. The public API also
validates and bounds all input and sets standard security headers (CSP, HSTS, nosniff, frame
options).
