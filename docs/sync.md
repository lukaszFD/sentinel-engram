# Sync Worker

`config/sync/engram_sync.py`, run by the systemd unit `sentinel-engram-sync` (a one-shot `docker compose run` of the
`engram-sync` image). A timer starts it **2 minutes after boot** and then **every hour** while the VM runs.

A timer run executes the phases `verdicts dns project blocklists project`, then logs `finished OK: …`.

## Phases

| Phase | Reads | Writes | Incremental by |
|---|---|---|---|
| `verdicts` | `engram_export.v_verdicts` (Cyber Sentinel) | `inet:fqdn` + `cs.*` tags, DNS forms, verdict node data | watermark on the last scan time, 24 h overlap |
| `dns` | `engram_export.fn_dns_seen(since)` (Cyber Sentinel) | `inet:fqdn` / `inet:dns:a` / `aaaa` with `.seen`, `#cs.seen` | watermark, 1 day overlap; first run reads 190 days back |
| `blocklists` | Pi-hole adlists over HTTPS | `#rep.blocklist.<slug>` added and removed | per-list SHA-256 and a domain diff |
| `project` | Cortex | Neo4j read model | full rebuild, stale nodes removed |

`project` runs twice in a timer run: once after Cyber Sentinel data, so the graph is fresh quickly, and once after the
blocklists.

## Watermarks and catching up

State lives in SQLite at `/srv/sentinel-engram/sync_state/engram_state.db`:

| Table | Holds |
|---|---|
| `kv` | watermarks for `verdicts` and `dns` |
| `bl_lists` | per-list SHA-256 and last fetch time |
| `bl_domains` | the last ingested domain set per list (for diffs) |
| `bl_pending` | queued add/delete operations, committed per batch |

Because every phase continues from its watermark, a VM that was off for weeks simply processes more rows on the next
start. A shutdown in the middle of a blocklist import resumes from `bl_pending`.

!!! warning "Run Engram at least monthly"
    Cyber Sentinel drops Postgres partitions older than **3 months** — `dns_queries` and `threat_indicators`
    included. Rows dropped there before Engram has read them are lost for Engram as well.

## Blocklists

- Lists are refreshed at most every `BLOCKLIST_REFRESH_HOURS` (24 h); an unchanged list (same SHA-256) costs nothing.
- One run spends at most `BLOCKLIST_MAX_MINUTES` (90 min) on blocklists; the rest is queued for the next run.
- A list that shrinks by more than half (`BLOCKLIST_SHRINK_GUARD`) is treated as a broken download and skipped.
- A list that fails to download (for example HTTP 410 Gone) is skipped with a warning; the run still succeeds.

The first full import (about 1.9 million domains) takes about an hour on NVMe; later runs take a few minutes.

## Security model

- Every Storm query is a constant string. Values from Cyber Sentinel and blocklists — attacker-controlled domain
  names — travel only through Storm variables, never concatenated into query text.
- Try-operators (`?=`) make Synapse skip values that fail type normalization instead of aborting a batch.
- Postgres access is read-only (`engram_reader`) over an SSH tunnel that exists only while the worker runs.
- The worker logs in to the Cortex as `engram-sync`, which can add nodes and tags but has no admin rights.
