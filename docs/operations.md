# Operations

## On demand

The VM does not start with Proxmox (`on_boot = false`). The usual cycle:

1. Start the Engram VM in Proxmox.
2. About 2 minutes after boot the sync timer runs a catch-up pass. After a week off it takes a few minutes.
3. Work with the graph (Neo4j Browser, Cortex API, n8n).
4. Shut the VM down in Proxmox.

!!! warning "Run Engram at least monthly"
    Cyber Sentinel keeps its data for 3 months. See [Sync Worker](sync.md#watermarks-and-catching-up).

## Sync by hand

```bash
ssh <user>@<engram-ip> 'sudo systemctl start sentinel-engram-sync'    # runs a full pass, waits until done
ssh <user>@<engram-ip> 'sudo journalctl -fu sentinel-engram-sync'     # follow it from another terminal
```

A good run ends with:

```
engram-sync finished OK: verdicts dns project blocklists project findings
```

Other useful commands on the VM:

```bash
systemctl list-timers sentinel-engram-sync.timer        # last and next run
sudo journalctl -u sentinel-engram-sync -b --no-pager   # this boot's runs
sudo docker ps                                          # cortex, neo4j healthy; nginx running
df -h /srv/sentinel-engram                              # data disk usage
```

## Name resolution

Both services are reached by name through Nginx. Add the records in Pi-hole (Local DNS):

```
<engram-ip>  cortex.<suffix>
<engram-ip>  neo4j.<suffix>
```

!!! tip "Firefox"
    Firefox with DNS over HTTPS bypasses Pi-hole and will not find these names. Exclude the domain or turn DoH off for
    the home network.

## Neo4j Browser

Open `https://neo4j.<suffix>/` and connect:

| Field | Value |
|---|---|
| Protocol | `bolt+s://` |
| Connection URL | `neo4j.<suffix>:443` |
| User | `neo4j` |
| Password | `vault_neo4j_password` from `group_vars/all/vault.yml` |

Show the password on the control machine (it is printed to your terminal only):

```bash
cd ansible && ansible-vault view group_vars/all/vault.yml | grep vault_neo4j_password
```

Ready-made queries are in [Cypher Queries](queries.md).

## Cortex (Synapse)

The Cortex HTTP API is at `https://cortex.<suffix>/`. Users and rights:

| User | Rights | Used by |
|---|---|---|
| `root` | admin | Ansible only |
| `engram-sync` | read, add nodes/props/tags, set node data | the sync worker |
| `n8n-agent` | read, add/remove `ai.*` tags only | n8n / AI agent (API key) |
| `analyst` | read, add nodes/props/tags, set node data | manual analysis |

The n8n-agent API key is minted once and kept on the VM:

```bash
ssh <user>@<engram-ip> 'sudo cat /opt/sentinel-engram/secrets/n8n_apikey'
```

## Capacity

The data disk is 25 GB on a thin pool. After the full blocklist import the Cortex and Neo4j use about 2–3 GB. Test P4
fails when the storage pool passes 80%, because thin pools are overcommitted.
