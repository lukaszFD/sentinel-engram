<div style="margin: 1.5rem 0 2rem; padding-bottom: 1.5rem; border-bottom: 1px solid var(--md-default-fg-color--lightest);">

  <p style="margin: 0 0 0.5rem; font-size: 0.75rem; font-weight: 600; color: var(--md-default-fg-color--light); text-transform: uppercase; letter-spacing: 0.08em;">
    Project
  </p>
  <p style="margin: 0 0 1.2rem; line-height: 1.9;">
    <img alt="status" src="https://img.shields.io/static/v1?label=status&message=experimental&color=ff9800&style=flat-square">
    <a href="https://github.com/lukaszFD/sentinel-engram/blob/main/LICENSE" target="_blank"><img alt="license" src="https://img.shields.io/github/license/lukaszFD/sentinel-engram?style=flat-square&color=blue" style="margin-left:6px;"></a>
    <a href="https://github.com/lukaszFD/sentinel-engram/commits/main" target="_blank"><img alt="last commit" src="https://img.shields.io/github/last-commit/lukaszFD/sentinel-engram?style=flat-square&color=brightgreen" style="margin-left:6px;"></a>
    <a href="https://github.com/lukaszFD/sentinel-engram/stargazers" target="_blank"><img alt="stars" src="https://img.shields.io/github/stars/lukaszFD/sentinel-engram?style=flat-square&logo=github" style="margin-left:6px;"></a>
    <a href="https://github.com/lukaszFD/cyber-sentinel" target="_blank"><img alt="companion" src="https://img.shields.io/static/v1?label=companion&message=Cyber%20Sentinel&color=455a64&style=flat-square&logo=github" style="margin-left:6px;"></a>
  </p>

  <p style="margin: 0 0 0.5rem; font-size: 0.75rem; font-weight: 600; color: var(--md-default-fg-color--light); text-transform: uppercase; letter-spacing: 0.08em;">
    Security &amp; Compliance
  </p>
  <p style="margin: 0 0 1.2rem; line-height: 1.9;">
    <img alt="Dependabot" src="https://img.shields.io/badge/Dependabot-enabled-025E8C?style=flat-square&logo=dependabot&logoColor=white" style="margin-left:6px;">
    <a href="https://securityscorecards.dev/viewer/?uri=github.com/lukaszFD/sentinel-engram" target="_blank">
      <img alt="OpenSSF Scorecard" src="https://api.securityscorecards.dev/projects/github.com/lukaszFD/sentinel-engram/badge" style="margin-left:6px;">
    </a>
    <a href="https://github.com/lukaszFD/sentinel-engram/actions/workflows/trivy.yml" target="_blank">
      <img alt="Trivy" src="https://img.shields.io/github/actions/workflow/status/lukaszFD/sentinel-engram/trivy.yml?branch=main&style=flat-square&logo=aquasec&logoColor=white&label=Trivy" style="margin-left:6px;">
    </a>
    <a href="https://github.com/lukaszFD/sentinel-engram/security/code-scanning" target="_blank"><img alt="CodeQL" src="https://img.shields.io/github/actions/workflow/status/lukaszFD/sentinel-engram/codeql.yml?branch=main&style=flat-square&logo=github&label=CodeQL"></a>
    <img alt="Pinned images" src="https://img.shields.io/badge/Images-pinned%20by%20digest-2e7d32?style=flat-square&logo=docker&logoColor=white" style="margin-left:6px;">
  </p>

  <p style="margin: 0 0 0.5rem; font-size: 0.75rem; font-weight: 600; color: var(--md-default-fg-color--light); text-transform: uppercase; letter-spacing: 0.08em;">
    Tech Stack
  </p>
  <p style="margin: 0; line-height: 1.9;">
    <img alt="Python" src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white">
    <img alt="ansible" src="https://img.shields.io/badge/IaC-Ansible-EE0000?style=flat-square&logo=ansible&logoColor=white" style="margin-left:6px;">
    <img alt="docker" src="https://img.shields.io/badge/Docker-Compose-2496ED?style=flat-square&logo=docker&logoColor=white" style="margin-left:6px;">
    <img alt="Synapse" src="https://img.shields.io/badge/CTI%20Graph-Vertex%20Synapse%202.252-5c2d91?style=flat-square" style="margin-left:6px;">
    <img alt="Neo4j" src="https://img.shields.io/badge/Graph%20View-Neo4j%202026.09-4581C3?style=flat-square&logo=neo4j&logoColor=white" style="margin-left:6px;">
    <img alt="Nginx" src="https://img.shields.io/badge/Proxy-Nginx%201.30-009639?style=flat-square&logo=nginx&logoColor=white" style="margin-left:6px;">
    <img alt="Ansible Vault" src="https://img.shields.io/badge/Secrets-Ansible%20Vault-EE0000?style=flat-square&logo=ansible&logoColor=white" style="margin-left:6px;">
    <img alt="n8n" src="https://img.shields.io/badge/Integration-n8n-EA4B71?style=flat-square&logo=n8n&logoColor=white" style="margin-left:6px;">
    <img alt="Proxmox" src="https://img.shields.io/badge/Host-Proxmox%20VM-E57000?style=flat-square&logo=proxmox&logoColor=white" style="margin-left:6px;">
    <img alt="OpenTofu" src="https://img.shields.io/badge/VM-OpenTofu-FFDA18?style=flat-square&logo=opentofu&logoColor=black" style="margin-left:6px;">
  </p>

</div>

---
# Sentinel Engram 🧠

**Sentinel Engram** is the long-term memory of [Cyber Sentinel](https://github.com/lukaszFD/cyber-sentinel). Cyber Sentinel watches the network and judges each threat in real time; Sentinel Engram remembers what it has seen and connects it over time.

It links AI threat verdicts, home DNS activity and Pi-hole blocklists in a **Vertex Synapse** CTI graph, with a **Neo4j** view for visual analysis. The graph gives **n8n** and AI agents the context they need to spot anomalies, instead of raw logs.

*An engram is the trace a memory leaves in the brain.*

---

## 📚 Project Documentation

Sentinel Engram is documented as part of the Cyber Sentinel project site, together with its architecture, data model, deployment and integration with the main platform:

👉 **[Cyber Sentinel project homepage](https://lukaszfd.github.io/cyber-sentinel/)**

*Note: Information is being added successively as the project evolves.*

---

## 🚀 Deployment

Sentinel Engram runs on one Proxmox VM. **OpenTofu** (`terraform/`, provider `bpg/proxmox`) owns the VM; **Ansible** (`ansible/`) owns everything inside it; `tests/test_engram.yml` proves the result.

| What | Where | In git |
|---|---|---|
| VM sizing, pinned Debian 13 image | `ansible/host_vars/engram_vm/main.yml` | yes |
| Site: Proxmox address/node/storages, VM IP, DNS, SSH user and key | `ansible/host_vars/engram_vm/local.yml` (+ `cs_rpi5/local.yml`) | **no** — copy the `.example` files |
| Proxmox API token secret | `ansible/host_vars/engram_vm/vault.yml` (ansible-vault) | **no** |
| Stack secrets (passwords, tunnel key, TLS) | `ansible/group_vars/all/vault.yml` (ansible-vault, from `tools/generate_vault.py`) | **no** |

The VM: 4 cores, 8 GB RAM (no ballooning), 20 GB system disk and 25 GB data disk at `/srv/sentinel-engram`, both on fast (SSD/NVMe) storage, `prevent_destroy` (the graph is long-term memory — rebuilding means removing that guard on purpose).

### One-time setup — Proxmox (root)

Replace `<fast-storage>`, `<data-storage>` and `<node>` with your values (the same as in `local.yml`; `<data-storage>` may be the same as `<fast-storage>` and needs content `images`).

```bash
pveum role add EngramLab -privs "VM.Allocate VM.Audit VM.Console VM.PowerMgmt VM.Config.CDROM VM.Config.CPU VM.Config.Cloudinit VM.Config.Disk VM.Config.HWType VM.Config.Memory VM.Config.Network VM.Config.Options Datastore.AllocateSpace Datastore.Audit SDN.Use"
pveum user add sentinel-engram@pve --comment "sentinel-engram automation"
for p in /vms/104 /storage/local /storage/<fast-storage> /storage/<data-storage> /sdn/zones/localnetwork/vmbr0; do pveum acl modify $p -user sentinel-engram@pve -role EngramLab; done
pveum user token add sentinel-engram@pve ansible --privsep 0       # note the secret

# Storage content types (once per Proxmox, needs Sys.Modify)
pvesm set local --content vztmpl,iso,backup,import
pvesm set <data-storage> --content backup,images

# Pinned Debian 13 cloud image as an import volume (checksum verified by Proxmox)
pvesh create /nodes/<node>/storage/local/download-url --content import \
  --filename debian-13-genericcloud-amd64-20261217-2695.qcow2 \
  --url https://cloud.debian.org/images/cloud/trixie/20261217-2695/debian-13-genericcloud-amd64-20261217-2695.qcow2 \
  --checksum 95353a3ba8480eb3560ccbb6cff82738d9d0fb066cc30fff9ce8d6978468f8cb82d5b935b8f150d3f481f33dba62be6b2236e7a79111e33569762269867a2e42 --checksum-algorithm sha512
```

### One-time setup — control machine

```bash
brew install opentofu                                   # or your package manager
cd ansible
cp host_vars/engram_vm/local.yml.example host_vars/engram_vm/local.yml   # edit
cp host_vars/cs_rpi5/local.yml.example   host_vars/cs_rpi5/local.yml     # edit
openssl rand -base64 32 > .vault_pass && chmod 600 .vault_pass          # keep a copy in a password manager
ansible-vault create host_vars/engram_vm/vault.yml                      # proxmox_token_secret: "<secret>"
python3 tools/generate_vault.py                                          # stack secrets, never printed (needs PyYAML + ansible-vault)
cd ../terraform && tofu init
```

### On demand

The VM does not start with Proxmox (`on_boot = false`). Start it when you need the graph: the sync timer runs a catch-up pass 2 minutes after boot (watermark-based, so a long gap just means more rows), then every hour while it runs. Shut the VM down when done. Run it at least monthly: Cyber Sentinel keeps `dns_queries` for 3 months.

```bash
ssh <user>@<engram-ip> 'sudo systemctl start sentinel-engram-sync'   # sync now (waits until done)
ssh <user>@<engram-ip> 'sudo journalctl -fu sentinel-engram-sync'    # follow it
```

Saved Cypher queries for the Neo4j Browser: [`queries/`](queries/).

### Build, connect, test

```bash
./deploy.sh                                                   # tofu apply (VM) + ansible-playbook 00_main.yml
cd ansible && ansible-playbook 07_cs_source_access.yml --limit cs_rpi5   # on Cyber Sentinel (owner, YubiKey)
ansible-playbook ../tests/test_engram.yml                     # expect: RESULT: 15/15 passed
```

`terraform/tf.sh` runs `tofu` with the token from ansible-vault in the environment only. The n8n-agent API key is minted once and kept on the VM: `sudo cat /opt/sentinel-engram/secrets/n8n_apikey`. Nginx (80/443) and SSH accept connections only from `engram_allowed_net` (UFW + a `DOCKER-USER` rule, because Docker-published ports bypass UFW).

---
## 🔗 Related Links

* **Cyber Sentinel:** [lukaszFD/cyber-sentinel](https://github.com/lukaszFD/cyber-sentinel)
* **Main Blog:** [Cyber Security](https://lukaszfd.github.io/ICYB_PW/)
* **GitHub Profile:** [lukaszFD](https://github.com/lukaszFD)

---
*Developed by Łukasz - Focused on Cyber Security Engineering.*