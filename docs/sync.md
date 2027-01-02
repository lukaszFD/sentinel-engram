# Sync Worker

`config/sync/engram_sync.py`, run by the systemd unit `sentinel-engram-sync` (a one-shot `docker compose run` of the
`engram-sync` image). A timer starts it **2 minutes after boot** and then **every hour** while the VM runs.

A timer run executes the phases `verdicts dns project blocklists project findings`, then logs `finished OK: …`.

## Phases

| Phase | Reads | Writes | Incremental by |
|---|---|---|---|
| `verdicts` | `engram_export.v_verdicts` (Cyber Sentinel) | `inet:fqdn` + `cs.*` tags, DNS forms, verdict node data | watermark on the last scan time, 24 h overlap |
| `dns` | `engram_export.fn_dns_seen(since)` (Cyber Sentinel) | `inet:fqdn` / `inet:dns:a` / `aaaa` with `.seen`, `#cs.seen` | watermark, 1 day overlap; first run reads 190 days back |
| `blocklists` | Pi-hole adlists over HTTPS | `#rep.blocklist.<slug>` added and removed | per-list SHA-256 and a domain diff |
| `project` | Cortex | Neo4j read model | full rebuild, stale nodes removed |
| `findings` | Cortex, the stored blocklists | `engram_inbox.engram_submit()` (Cyber Sentinel) | each finding is handed in once |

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
| `bl_added` | domains that a malware or phishing list added after its first import, kept 120 days |
| `findings` | what was handed in to Cyber Sentinel |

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

## Findings

The last phase looks for things worth a look in the domains asked for at home in the last 90 days. The rules are fixed,
no AI is involved here: Cyber Sentinel makes a report of the findings. After `finished OK` the VM can be switched off.

| Rule | Finds | Left out |
|---|---|---|
| `neighbour` | a domain on no list that shares an address with a malicious one | private addresses; addresses with more than 10 domains (CDN, hosting) |
| `listed_later` | a domain put on a malware or phishing list after it was first asked for | domains that such a list had before; the first import of a list |
| `verdict_gap` | every verdict harmless (score 1 or 2), but two malware or phishing lists name it | collections of other lists, the own list of Cyber Sentinel |
| `idle_list` | a list against ads or tracking that covers no domain that the other lists do not cover too | lists against malware; the first 90 days |

- The day in `listed_later` is the day Engram saw the change, so it is as exact as the time between two starts.
- All lists reported as `idle_list` at one time can be removed together.
- At most 200 findings in one run, the rest in the next. If an earlier phase failed, nothing is handed in.
- Without `vault_cs_pg_writer_password` the phase is skipped ([how to switch it on](integration.md#handing-in-findings)).

See what would be handed in, without doing it:

```bash
cd /opt/sentinel-engram && sudo docker compose -f docker-compose-sentinel-engram.yml -p sentinel-engram \
  --profile sync run --rm engram-sync findings --dry-run
```

Test with a throwaway Cortex: `tests/test_findings.py`.

## Security model

- Every Storm query is a constant string. Values from Cyber Sentinel and blocklists — attacker-controlled domain
  names — travel only through Storm variables, never concatenated into query text.
- Try-operators (`?=`) make Synapse skip values that fail type normalization instead of aborting a batch.
- Postgres access is read-only (`engram_reader`) over an SSH tunnel that exists only while the worker runs. Only
  `findings` uses another role, `engram_writer`, which can run one function.
- The worker logs in to the Cortex as `engram-sync`, which can add nodes and tags but has no admin rights.
