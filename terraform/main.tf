# ============================================================
# Sentinel Engram — the Engram VM on Proxmox (OpenTofu, bpg/proxmox)
# ============================================================
# OpenTofu owns the VM (hardware, disks, cloud-init); Ansible
# (ansible/00_main.yml) owns everything inside it.
#
# Settings come from the Ansible host_vars of engram_vm (read with
# yamldecode): main.yml (sizing, pinned image; committed) merged
# with local.yml (site: addresses, users, storages; gitignored).
# Token: PROXMOX_VE_API_TOKEN, set by ./tf.sh from ansible-vault —
# never stored on disk.
#
# Prerequisite (one-time, root on Proxmox, see README): the Debian
# cloud image as <image_storage>:import/<file>.
# ============================================================

locals {
  hv = "${path.module}/../ansible/host_vars/engram_vm"
  cfg = merge(
    yamldecode(file("${local.hv}/main.yml")),
    yamldecode(file("${local.hv}/local.yml")),
  )
  image_file = "debian-13-genericcloud-amd64-${local.cfg.debian_release}.qcow2"
}

provider "proxmox" {
  endpoint = "https://${local.cfg.proxmox_host}:8006/"
  insecure = true # self-signed Proxmox certificate on the LAN
}

resource "proxmox_virtual_environment_vm" "engram" {
  node_name   = local.cfg.proxmox_node
  vm_id       = local.cfg.vm_id
  name        = local.cfg.vm_name
  description = "Sentinel Engram (CTI knowledge graph). Managed by OpenTofu + Ansible."
  tags        = ["sentinel-engram"]

  on_boot = false # on demand: start the VM, the sync timer catches up after boot
  started = true
  # Keep the token's ACL on /vms/<vm_id> when the VM is destroyed: with
  # purge, Proxmox drops it and the least-privilege token can no longer
  # re-create the VM (403) until root re-grants it.
  purge_on_destroy = false
  machine          = "q35"
  bios             = "seabios"

  operating_system { type = "l26" }
  agent { enabled = false } # no guest agent: Ansible needs only SSH

  cpu {
    cores = local.cfg.vm_cores
    type  = "host" # single node, no migration: full CPU feature set
  }

  memory {
    dedicated = local.cfg.vm_memory_mb
    floating  = 0 # ballooning off: Neo4j JVM and LMDB want fixed memory
  }

  scsi_hardware = "virtio-scsi-single"
  boot_order    = ["scsi0"]

  # System disk on fast storage: OS, Docker images.
  disk {
    interface    = "scsi0"
    datastore_id = local.cfg.vm_os_storage
    import_from  = "${local.cfg.image_storage}:import/${local.image_file}"
    size         = local.cfg.vm_os_disk_gb
    discard      = "on"
    ssd          = true
    iothread     = true
  }

  # Data disk: Cortex LMDB, Neo4j store, sync state
  # (mounted at engram_data_base by ansible/00_bootstrap_vm.yml).
  # Fast storage: LMDB is write-heavy; thin-provisioned with discard,
  # so the pool only holds what is actually written.
  disk {
    interface    = "scsi1"
    datastore_id = local.cfg.vm_data_storage
    size         = local.cfg.vm_data_disk_gb
    discard      = "on"
    ssd          = true
    iothread     = true
  }

  network_device {
    bridge = local.cfg.vm_bridge
    model  = "virtio"
  }

  serial_device {}
  vga { type = "serial0" }

  initialization {
    datastore_id = local.cfg.vm_os_storage
    interface    = "ide2"
    upgrade      = false
    ip_config {
      ipv4 {
        address = local.cfg.vm_ip_cidr
        gateway = local.cfg.vm_gateway
      }
    }
    dns { servers = split(" ", local.cfg.vm_nameservers) }
    user_account {
      username = local.cfg.vm_user
      keys     = [trimspace(file(pathexpand("${local.cfg.vm_ssh_key_file}.pub")))]
    }
  }

  lifecycle {
    # The graph is the long-term memory: deleting the VM loses it.
    # Remove this guard on purpose before a rebuild (-replace).
    prevent_destroy = true
  }
}

output "vm" {
  value = {
    id   = proxmox_virtual_environment_vm.engram.vm_id
    name = proxmox_virtual_environment_vm.engram.name
    ip   = local.cfg.vm_ip_cidr
  }
  sensitive = true # keep the site address out of logs and CI output
}
