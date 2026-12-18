# Data Model

Engram stores facts twice, for two purposes:

- **Synapse Cortex** — the source of truth. Standard Synapse forms with tags; nothing is ever deleted by the sync.
- **Neo4j** — a read model for people. Rebuilt from the Cortex by every `project` phase; stale nodes are removed.

## Synapse (source of truth)

| Form | Comes from | Notes |
|---|---|---|
| `inet:fqdn` | verdicts, DNS, blocklists | `.seen` = first/last time seen at home |
| `inet:dns:a`, `inet:dns:aaaa` | verdicts, DNS | domain → IP resolution, with `.seen` |
| `inet:ipv4`, `inet:ipv6` | created by the DNS forms | |

| Tag | Meaning | Written by |
|---|---|---|
| `cs.verdict` | Cyber Sentinel produced an AI verdict for the domain | sync (`verdicts`) |
| `cs.score.<0-9>` | threat score of that verdict | sync |
| `cs.malicious` | the AI verdict says malicious | sync |
| `cs.src.<provider>` | CTI source used for the verdict (VirusTotal, urlscan.io, …) | sync |
| `cs.seen` | domain resolved by a device on the home network | sync (`dns`) |
| `rep.blocklist.<slug>` | domain is on that blocklist | sync (`blocklists`) |
| `ai.*` | annotations by the n8n / AI agent | n8n-agent (reserved, not filled yet) |

The full verdict row (indicator and analysis ids, threat label and level, confidence, scan count, providers) is kept
as node data `cs_verdict` on the `inet:fqdn` node.

## Neo4j (read model)

```mermaid
flowchart LR
    D((Domain)) -- RESOLVES_TO --> I((IP))
    D -- CHECKED_BY --> S((Source))
    D -- LISTED_ON --> B((Blocklist))
    D -- ATTRIBUTED_TO --> M((MalwareFamily))
```

| Label | Key | Properties |
|---|---|---|
| `Domain` | `name` | `score`, `verdict`, `malicious`, `seen_home`, `first_seen`, `last_seen`, `ai_tags` |
| `IP` | `addr` | `version` (4 or 6) |
| `Source` | `name` | CTI provider |
| `Blocklist` | `slug` | |
| `MalwareFamily` | `name` | reserved (`cs.mal.*` tags), not filled yet |

| Relationship | Properties |
|---|---|
| `RESOLVES_TO` | `first_seen`, `last_seen` |
| `CHECKED_BY`, `LISTED_ON`, `ATTRIBUTED_TO` | — |

Every node and relationship also has `projected_at` (time of the projection run). Constraints and indexes are in
`config/neo4j/schema.cypher`.

### What is projected

Neo4j does not hold the whole Cortex (the blocklists alone are almost two million domains). The projection takes:

1. every domain with a Cyber Sentinel verdict;
2. every domain seen at home that is on a blocklist;
3. the DNS resolutions of verdict domains, and the other domains that resolve to the same IPs (one-hop pivot).

The cap is `NEO4J_MAX_NODES` (default 20,000) per query. For anything wider, query the Cortex with Storm.
