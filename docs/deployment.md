# Deployment

Sentinel Engram runs on one Proxmox VM. **OpenTofu** (`terraform/`, provider `bpg/proxmox`) owns the VM; **Ansible**
(`ansible/`) owns everything inside it; `tests/test_engram.yml` proves the result.

## What lives where

| What | Where | In git |
|---|---|---|
| VM sizing, pinned Debian 13 image | `ansible/host_vars/engram_vm/main.yml` | yes |
| Image tags + digests, stack settings | `ansible/group_vars/all/all_servers.yml` | yes |
| Site: Proxmox address/node/storages, VM IP, DNS, SSH user and key | `ansible/host_vars/engram_vm/local.yml` (+ `cs_rpi5/local.yml`) | **no** — copy the `.example` files |
| Proxmox API token secret | `ansible/host_vars/engram_vm/vault.yml` (ansible-vault) | **no** |
| Stack secrets (passwords, tunnel key, TLS) | `ansible/group_vars/all/vault.yml` (ansible-vault, from `tools/generate_vault.py`) | **no** |
| OpenTofu state | `terraform/terraform.tfstate` | **no** |

## One-time setup — Proxmox (root)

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

## One-time setup — control machine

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

## Build, connect, test

```bash
./deploy.sh                                                              # tofu apply (VM) + ansible-playbook 00_main.yml
cd ansible && ansible-playbook 07_cs_source_access.yml --limit cs_rpi5   # on Cyber Sentinel (owner, YubiKey)
ansible-playbook ../tests/test_engram.yml                                # expect: RESULT: 15/15 passed
```

`terraform/tf.sh` runs `tofu` with the token from ansible-vault in the environment only; the secret is never written
to disk.

### What `00_main.yml` does

| Playbook | Does |
|---|---|
| `00_bootstrap_vm.yml` | waits for cloud-init, formats and mounts the data disk (ext4, label `engram-data`) |
| `01_setup_secrets.yml` | `.env`, TLS files and the tunnel key from ansible-vault |
| `02_setup_security.yml` | UFW: SSH/80/443 from `engram_allowed_net` only; `DOCKER-USER` rule |
| `03_setup_system.yml` | packages, Docker from the official repository, sysctl for LMDB |
| `04_1` … `04_4` | stack files, containers, Cortex users and the n8n-agent API key, Neo4j constraints and indexes |
| `05_deploy_proxy.yml` | Nginx TLS sites for `cortex.<suffix>` and `neo4j.<suffix>` |
| `06_setup_sync.yml` | sync image, systemd unit and timer, a first sync pass on a fresh install |

`07_cs_source_access.yml` is not part of `00_main.yml`: it runs on the Cyber Sentinel host (see
[Cyber Sentinel Integration](integration.md)).

## Idempotency

A second `./deploy.sh` must report `changed=0`, and `terraform/tf.sh plan` must say "No changes". Both are part of
every change's test (see [Testing](testing.md)).

## Rebuilding the VM

The VM has `prevent_destroy`. To rebuild from scratch — this deletes the graph:

1. Set `prevent_destroy = false` in `terraform/main.tf`.
2. `terraform/tf.sh destroy`, then restore `prevent_destroy = true`.
3. Remove the old SSH host key (`ssh-keygen -R <engram-ip>`), then `./deploy.sh`.

`purge_on_destroy = false` keeps the token's ACL on `/vms/<vm_id>`; with purge, Proxmox would drop it and the token
could not re-create the VM.

Day-to-day use (on demand, manual sync, Neo4j Browser): [Operations](operations.md).
