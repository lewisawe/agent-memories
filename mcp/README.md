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

The managed MCP server exposes read tools (`select_query`, `list_tables`, `get_table_schema`,
`explain_query`, `show_statement`, `show_running_queries`) and also write tools
(`create_database`, `create_table`, `insert_rows`). Access is **not** read-only by default: with
an API key it is determined by the role assigned to the service account, and with OAuth by the
read and/or write scopes you approve in the **Authorize MCP Access** dialog.

For an auditor you want inspect-never-alter, so pin it down one of two ways:

- **OAuth (preferred):** approve only the read scope when authorizing the connection.
- **API key:** disable the write tools in the client config. This repo's Kiro CLI setup sets
  `"disabledTools": ["create_database", "create_table", "insert_rows"]`, leaving only read tools
  reachable.

The server also enforces one statement per call, a 16,384-character statement limit, a 20-second
query timeout, 10 KiB responses, a default `LIMIT` of 25 rows on unbounded `SELECT`s, and blocks
`crdb_internal`, `pg_catalog`, `information_schema`, `pg_extension`, and `system`. Combined with
the above, an auditor cannot alter or overload the system of record.

## Required role

The service account (or your Cloud user, for OAuth) needs **Cluster Operator** or **Cluster Admin**
on the cluster. **Cluster Developer is not sufficient**: it permits viewing cluster details, so
`get_cluster` succeeds, while `list_databases`, `list_tables`, and `select_query` all fail with
`unauthorized`. Assign the role at cluster scope on the Cloud Console **Access Management** page.

## Setup (one time)

1. In the CockroachDB Cloud Console, create a **service account** and an **API key**, and grant it
   **Cluster Operator** (or Cluster Admin) on this cluster. Copy the secret key.
2. Find your **Cluster ID** in the console URL:
   `https://cockroachlabs.cloud/cluster/{YOUR_CLUSTER_ID}/overview`.
3. Copy [`.cursor/mcp.json.example`](../.cursor/mcp.json.example) to `.cursor/mcp.json` and fill the
   placeholders (or use the Claude Code command below). Restart your tool and authenticate.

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

With write tools disabled in the client (or only the read scope approved under OAuth), plus the
server's single-statement calls, row limits, and 20-second timeout, an auditor cannot alter or
overload the system of record.
