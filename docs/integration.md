# Cyber Sentinel integration

Sentinel Engram reads from Cyber Sentinel. It can also hand in what it found, through one database function of Cyber Sentinel, and writes nothing else there. This page lists every change it makes on the Cyber Sentinel side and how to move them into the Cyber Sentinel repository.

## What playbook 07 creates on a Cyber Sentinel host

| Object | Where | Purpose |
|---|---|---|
| system user `engram-tunnel` | host OS | SSH local forward only — `restrict,port-forwarding,permitopen="10.10.10.9:5432",from="<engram host IP>"`, shell `/usr/sbin/nologin` |
| role `engram_reader` | Postgres | `LOGIN`, `NOINHERIT`, `CONNECTION LIMIT 3`, `default_transaction_read_only=on`, `statement_timeout=300s` |
| schema `engram_export` | Postgres | owned by `postgres`; `engram_reader` has `USAGE` only |
| view `engram_export.v_verdicts` | Postgres | one row per `threat_indicators` row, joined with the DNS query, AI verdict, threat level and providers |
| function `engram_export.fn_dns_seen(timestamp)` | Postgres | `SECURITY DEFINER`, aggregated `(domain, response_ip)` pairs since a timestamp; the time filter runs before aggregation, so `dns_queries` partitions are pruned |

Nothing is created in, altered in or granted on `cyber_sentinel` or `cyber_sentinel_ai`. The reader cannot query any Cyber Sentinel table directly.

## Why an SSH tunnel instead of publishing port 5432

- `postgres_db` has no published port in `docker-compose-cyber-sentinel.yml`.
- A Docker-published port would bypass UFW, because Docker writes its own iptables rules. Limiting it to the Engram VM would need a `DOCKER-USER` rule on the Pi.
- The tunnel exists only while a sync run is in progress. It needs no change to the Cyber Sentinel compose file or firewall, and it encrypts the connection.

## Handing in findings

The last phase of the sync, [`findings`](sync.md#findings), calls `engram_inbox.engram_submit()` in Cyber Sentinel's Postgres. Function and role `engram_writer` belong to Cyber Sentinel (`config/postgres/db_engram.sql`, playbook 04.3). The role can run this one function and read no table. The connection uses the same SSH tunnel: no new port, firewall rule or key.

It is off until both sides have the same password:

1. Cyber Sentinel: add `vault_engram_db_password` to the host's `vault.yml` (`ansible/tools/vault_add_secret.sh`) and run 04.3.
2. Here: put the same value into `group_vars/all/vault.yml` as `vault_cs_pg_writer_password` (`ansible-vault edit`) and run `01_setup_secrets.yml`.

## Running playbook 07 on production

Engram reads from the production Cyber Sentinel (`cs_rpi5`). Its SSH login uses the owner's YubiKey, so playbook 07 is run by the owner, not by automation:

```bash
cd ansible && ansible-playbook 07_cs_source_access.yml --limit cs_rpi5
```

Run it once after the first Engram deploy, and again whenever `vault_cs_tunnel_public_key`, `vault_cs_pg_reader_password` or the Engram VM address changes. Until then the first sync (playbook 06) and test check S1 fail with a tunnel or login error.

## Making it permanent in the Cyber Sentinel repository

1. Copy `config/cyber-sentinel/db_engram_export.sql` to `config/postgres/` in Cyber Sentinel.
2. Add a render + execute step for it to `04_3b_db_postgres.yml`, after `db_ai_pipeline.sql`. The template needs `cs_pg_reader_user` and `vault_cs_pg_reader_password` in Cyber Sentinel's vars.
3. Move the `engram-tunnel` user tasks (`[07.1.1]`–`[07.1.5]`) into a Cyber Sentinel playbook, or keep running playbook 07 for that part only.

## Pi-hole Local DNS

Add these records in Cyber Sentinel (`config/dns/dnsmasq.d` or the Pi-hole UI):

```
<Engram VM IP>  cortex.engram.prod
<Engram VM IP>  neo4j.engram.prod
```

n8n on the Pi reaches the Cortex API through `https://cortex.engram.prod`.
