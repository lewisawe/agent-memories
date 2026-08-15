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

## CockroachDB tools used (2 of the required tools)

- **Distributed Vector Indexing.** `known_patterns.embedding` and `agent_memory.embedding`
  are `VECTOR(256)` columns with vector indexes. The agent recalls typologies and prior
  memories with `embedding <-> $query` similarity search (`src/fraud_blackbox/memory.py`).
  The same operator works under `AS OF SYSTEM TIME`, which is what makes faithful replay of
  "what did it recall then" possible (proven in `poc/vector_time_travel.py`).
- **Cloud Managed MCP Server.** A compliance auditor connects Claude Code / Cursor / VS Code
  to `https://cockroachlabs.cloud/mcp` (read-only by default) and queries the same
  `agent_memory` and `decisions` tables in natural language. The agent *writes* the ledger;
  the auditor *reads* it back through MCP. Config and auditor prompts: [`mcp/README.md`](mcp/README.md),
  [`.cursor/mcp.json`](.cursor/mcp.json).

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
    UI[Dashboard] --> API[FastAPI on Lambda]
    API -->|Converse: Nova Pro| BR[Amazon Bedrock]
    API -->|Titan embeddings| BR
  end
  subgraph CockroachDB Cloud
    MEM[(agent_memory\nappend-only + VECTOR)]
    DEC[(decisions\nappend-only + snapshot_hlc)]
    CLM[(case_claims\nserializable)]
    PAT[(known_patterns\nVECTOR index)]
  end
  API -->|claim / write / recall / replay| MEM
  API --> DEC
  API --> CLM
  API --> PAT
  Auditor[Auditor: Claude/Cursor] -->|MCP select_query| MEM
  Auditor -->|MCP AS OF SYSTEM TIME| DEC
```

## The three proofs

Each is a runnable script that executes against the real cluster and Bedrock.

- **Time-travel replay** (`poc/vector_time_travel.py`): vector similarity search combined
  with `AS OF SYSTEM TIME` returns only the memory that existed at the snapshot, so recall is
  reconstructed faithfully.
- **Serializable concurrency** (`scripts/smoke.py`): 12 agents race for one case; exactly one
  wins, so no duplicate report is filed.
- **Failover / durable memory** (`scripts/failover_demo.py`): an agent crashes mid-task; its
  partial memory survives, no half-finished decision is fabricated, and a second agent
  resumes from the durable memory and finalizes exactly one decision.

## Run locally

Prerequisites: Python 3.12+, [uv](https://docs.astral.sh/uv/), a CockroachDB Cloud cluster,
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
db/schema.sql                append-only ledger + vector indexes + serializable claims
src/fraud_blackbox/
  config.py                  env config, Lambda-safe boto3 session, TLS cert handling
  db.py                      connections + serializable retry + cluster_logical_timestamp
  embeddings.py              Titan embeddings
  memory.py                  write / recall (vector) / replay (AS OF SYSTEM TIME + ledger)
  claims.py                  serializable single-winner case claim
  cases.py                   case ingestion
  agent.py                   Nova triage loop + crash-recovery resume
  api.py                     FastAPI + Mangum handler, serves the dashboard
web/landing.html             marketing/explainer home page (served at /)
web/index.html               product console (served at /app): Overview, Triage console,
                             Audit & replay, Typologies (shadcn-style, served by the API)
poc/ , scripts/              the three proofs, seeding, reset
deploy/                      Dockerfile, deploy.sh, bundled CA cert
mcp/README.md                auditor read-path via the Cloud Managed MCP Server
```

## Security notes

This is a hackathon demo. Two deliberate simplifications you would change for production:

- The Lambda **Function URL is public and unauthenticated** so judges can reach it. Put it
  behind authentication (IAM, Cognito, or API Gateway with an authorizer) for real use.
- The database URL, including its password, is stored as a **Lambda environment variable**.
  Use AWS Secrets Manager and a KMS key instead.

The MCP auditor path is read-only by default, the AOST timestamp is validated before it is
used in a query, and the agent's decision output is constrained by a tool schema. The public
API also validates and bounds all input, sets standard security headers (CSP, HSTS, nosniff,
frame options), and applies a best-effort per-IP rate limit.
