# Architecture

## Components

```mermaid
flowchart LR
    subgraph CS["Cyber Sentinel (Raspberry Pi)"]
        PG[("Postgres<br/>engram_export schema")]
        SSHD["sshd<br/>engram-tunnel user"]
    end

    subgraph WEB["Internet"]
        BL["Public blocklists<br/>(Pi-hole adlists)"]
    end

    subgraph VM["Engram VM (Proxmox)"]
        SYNC["engram-sync<br/>(systemd timer)"]
        CORTEX[("Synapse Cortex<br/>source of truth")]
        NEO[("Neo4j<br/>read model")]
        NGINX["Nginx TLS"]
    end

    USER["Analyst / Neo4j Browser"]
    N8N["n8n / AI agent"]

    SYNC -- "SSH local forward<br/>(only during a run)" --> SSHD
    SSHD --> PG
    SYNC -- "HTTPS download" --> BL
    SYNC -- "Storm (HTTP API)" --> CORTEX
    SYNC -- "Bolt" --> NEO
    NGINX -- "cortex.&lt;suffix&gt;" --> CORTEX
    NGINX -- "neo4j.&lt;suffix&gt;" --> NEO
    USER --> NGINX
    N8N --> NGINX
```

| Component | Container | Role |
|---|---|---|
| **Synapse Cortex** | `engram-cortex` | CTI graph, the source of truth. Every fact is a Synapse node with tags (`cs.*`, `rep.blocklist.*`, `ai.*`). |
| **Neo4j** | `engram-neo4j` | Read model for visual analysis. Rebuilt from the Cortex by the `project` phase; never edited by hand. |
| **Nginx** | `engram-nginx` | The only published service: TLS on 443, 80 redirects to 443. Two names: `cortex.<suffix>` and `neo4j.<suffix>`. |
| **Sync worker** | `engram-sync` (run on demand) | Python worker started by a systemd timer: reads Cyber Sentinel and blocklists, writes the Cortex, projects into Neo4j. |

All images are pinned by tag and digest in `ansible/group_vars/all/all_servers.yml`; the sync image is built locally
from `config/sync/`.

## Infrastructure

```mermaid
flowchart TB
    TOFU["OpenTofu<br/>terraform/main.tf"] -- "Proxmox API token<br/>(least privilege)" --> PVE["Proxmox VE"]
    PVE --> VMBOX["Engram VM<br/>Debian 13 cloud image"]
    ANS["Ansible<br/>ansible/00_main.yml"] -- SSH --> VMBOX
    TEST["tests/test_engram.yml"] -. "API + SSH, read-only" .-> PVE
    TEST -.-> VMBOX
```

- **OpenTofu** (provider `bpg/proxmox`) owns the VM: CPU, memory, disks, cloud-init user and network. The VM has
  `prevent_destroy` — the graph is long-term memory.
- **Ansible** owns everything inside the VM: data disk, firewall, Docker, the stack, Cortex users, Nginx and the sync
  timer.
- `./deploy.sh` runs both, in that order.

| Resource | Value |
|---|---|
| CPU / RAM | 4 cores (`host` type), 8 GB, no ballooning |
| System disk `scsi0` | 20 GB on fast storage (Debian, Docker, images) |
| Data disk `scsi1` | 25 GB on fast storage, ext4 label `engram-data`, mounted at `/srv/sentinel-engram` |
| Start on boot | no — the VM runs on demand |

The data disk sits on fast storage on purpose: the Cortex LMDB is write-heavy, and the first blocklist import was I/O
bound on an HDD (about 40% iowait). On NVMe the same import is CPU bound and takes about an hour.

## Network

| Port | Open to | Service |
|---|---|---|
| 22 | `engram_allowed_net` | SSH (key only) |
| 80 | `engram_allowed_net` | Redirect to HTTPS |
| 443 | `engram_allowed_net` | Nginx → Cortex API / Neo4j Browser and Bolt |
| 4443, 27492, 7474, 7687 | nobody | Cortex and Neo4j ports, bound to the Docker network only |

UFW denies everything else. Docker-published ports bypass UFW, so a `DOCKER-USER` rule drops new connections from
outside `engram_allowed_net` as well.

Cyber Sentinel's Postgres is never exposed: the sync worker reaches it through an SSH local forward that exists only
while a sync run is in progress (see [Cyber Sentinel Integration](integration.md)).
