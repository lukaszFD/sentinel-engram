#!/usr/bin/env bash
# Sentinel Engram — whole build: VM by OpenTofu, then the stack by Ansible.
# Extra arguments go to ansible-playbook (e.g. --tags, -v).
set -euo pipefail
cd "$(dirname "$0")"
terraform/tf.sh apply -input=false -auto-approve
cd ansible && ~/ansible_mac_venv/bin/ansible-playbook 00_main.yml "$@"
