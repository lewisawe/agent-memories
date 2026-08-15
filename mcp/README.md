# Auditing the memory ledger through the CockroachDB Cloud Managed MCP Server

The triage agent *writes* its memory to CockroachDB. A compliance auditor *reads* that
same memory back through the **CockroachDB Cloud Managed MCP Server** (one of the two
required CockroachDB tools, alongside Distributed Vector Indexing). No proxy, no custom
server: the auditor connects Claude Code / Cursor / VS Code straight to the cluster and
asks questions in natural language. The MCP server turns them into read-only SQL against
the append-only `agent_memory` and `decisions` tables.

This closes the loop that makes the project a "black box" recorder:

```
agent  --writes-->  agent_memory / decisions  (append-only ledger on CockroachDB)
auditor  --reads via MCP (select_query)-->  same ledger, replayable at any timestamp
```

## Why this matters

The managed MCP server is **read-only by default** with full audit logging, so an auditor
can interrogate live agent memory without any risk of mutating it. That is exactly the
posture you want for financial-crime review: inspect, never alter.

## Setup (one time)

1. In the CockroachDB Cloud Console, create a **service account** and an **API key**, and
   grant it a read role on this cluster. Copy the secret key.
2. Find your **Cluster ID** in the console URL:
   `https://cockroachlabs.cloud/cluster/{YOUR_CLUSTER_ID}/overview`.
3. Fill the placeholders in [`.cursor/mcp.json`](../.cursor/mcp.json) (or use the Claude Code
   command below). Restart your tool and authenticate.

Claude Code, scoped to this single cluster:

```bash
claude mcp add cockroachdb-cloud https://cockroachlabs.cloud/mcp \
  --transport http \
  --header "mcp-cluster-id: <YOUR_CLUSTER_ID>" \
  --header "Authorization: Bearer <YOUR_SERVICE_ACCOUNT_API_KEY>"
```

OAuth (short-lived tokens, recommended) works too: omit the `Authorization` header and run
`claude /mcp` to authenticate in the browser.

## Auditor prompts (natural language → `select_query` on the ledger)

Paste these into any MCP-connected assistant after connecting.

- **Recent escalations and why**
  > List the 5 most recent rows in the `decisions` table where action = 'escalate',
  > showing case_id, confidence, model_id, and the rationale.

- **Full memory trail for a case**
  > Show every row in `agent_memory` for case_id `<CASE_ID>` ordered by ts, with kind and content.
  > This is the exact sequence the agent observed, recalled, reasoned, and decided.

- **Point-in-time replay (time travel)**
  > For case_id `<CASE_ID>`, read the `snapshot_hlc` from its row in `decisions`, then run:
  > `SELECT kind, content, ts FROM agent_memory AS OF SYSTEM TIME '<snapshot_hlc>'
  >  WHERE case_id = '<CASE_ID>' ORDER BY ts;`
  > This reconstructs exactly what the agent knew at the instant it decided.

- **Decision distribution**
  > How many decisions are there of each action (flag / clear / escalate)?

- **Which typologies drive escalations**
  > Join `decisions.recalled_ids` against `known_patterns` and tell me which typologies
  > appear most often in escalated cases.

Because the server enforces read-only tools, single-statement calls, row limits, and a
20-second timeout, an auditor cannot accidentally alter or overload the system of record.
