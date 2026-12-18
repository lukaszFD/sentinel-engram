# Sentinel Engram 🧠

**Sentinel Engram** is the long-term memory of [Cyber Sentinel](https://lukaszfd.github.io/cyber-sentinel/).
Cyber Sentinel watches the home network and judges each threat in real time; Sentinel Engram remembers what it has
seen and connects it over time.

It links AI threat verdicts, home DNS activity and Pi-hole blocklists in a **Vertex Synapse** CTI graph, with a
**Neo4j** view for visual analysis. The graph gives **n8n** and AI agents the context they need to spot anomalies,
instead of raw logs.

*An engram is the trace a memory leaves in the brain.*

## Why a separate memory

Cyber Sentinel keeps its Postgres data for **3 months** (monthly partitions). That is enough to judge today's
traffic, but not to answer questions such as:

- Has this domain, or the IP behind it, shown up before — months ago, under another name?
- Which domains share infrastructure with something the AI already flagged?
- Which domains seen at home are on malware or phishing blocklists, but were never flagged by the AI (and the
  other way round)?

Engram keeps that history without limit and models it as a graph, where such questions are short queries.

## At a glance

| | |
|---|---|
| **Runs on** | one Proxmox VM, on demand (start it when you need the graph) |
| **Built by** | OpenTofu (the VM) + Ansible (everything inside it) |
| **Stores** | Vertex Synapse Cortex 2.252 — the source of truth |
| **Shows** | Neo4j 2026.09 — a read model rebuilt by every sync |
| **Feeds from** | Cyber Sentinel Postgres (read-only, SSH tunnel) and public blocklists |
| **Access** | Nginx TLS: `cortex.<suffix>` (Synapse HTTP API) and `neo4j.<suffix>` (Neo4j Browser) |
| **Proved by** | `tests/test_engram.yml` — 15 checks on the real VM |

## Where to start

- How the pieces fit: [Architecture](architecture.md)
- What is in the graph: [Data Model](data-model.md)
- Build it: [Deployment](deployment.md)
- Use it day to day: [Operations](operations.md) and [Cypher Queries](queries.md)
