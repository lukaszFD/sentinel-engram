# Testing

`tests/test_engram.yml` is the acceptance test. It is read-only: it changes nothing on Proxmox or the VM. Every check
prints `PASS` or `FAIL`, and the play fails at the end if any check failed.

```bash
cd ansible && ansible-playbook ../tests/test_engram.yml     # expect: RESULT: 15/15 passed
```

## Checks

| Id | Area | Passes when |
|---|---|---|
| P1 | Proxmox | the VM exists, has the configured name and is running |
| P2 | Proxmox | cores and memory as configured, ballooning off, no start on boot (on demand) |
| P3 | Proxmox | `scsi0` on the OS storage and `scsi1` on the data storage, with the configured sizes |
| P4 | Proxmox | the data disk's storage pool is below 80% used (thin pools are overcommitted) |
| N1 | Network | `https://cortex.<suffix>/api/v1/active` through Nginx reports active |
| N2 | Network | `https://neo4j.<suffix>/` through Nginx returns 200 |
| N3 | Network | `http://<vm>/` redirects (301) to HTTPS |
| N4 | Network | Cortex and Neo4j ports 4443, 27492, 7474, 7687 are not reachable from the LAN |
| V1 | VM | `engram-cortex` and `engram-neo4j` healthy, `engram-nginx` running |
| V2 | VM | `/srv/sentinel-engram` is on the data disk (label `engram-data`) |
| V3 | VM | Neo4j schema has at least 5 constraints |
| V4 | VM | the sync timer is enabled and active |
| V5 | VM | UFW active, default deny incoming, no rule open to Anywhere |
| V6 | VM | the `DOCKER-USER` rule drops connections from outside the allowed network |
| S1 | Sync | the last finished sync run since boot succeeded (needs playbook 07 on Cyber Sentinel) |

## Rules for every change

Nothing is "ready" until its test has passed on the real VM:

1. Define the check first, with concrete pass/fail criteria.
2. **Baseline:** run the test before the change; it must show the problem or the missing feature.
3. Deploy, then run the same test until it passes.
4. **Idempotency:** run `./deploy.sh` again — it must report `changed=0` — and `terraform/tf.sh plan` must say
   "No changes".
5. Record the baseline and final results in the pull request's `## Tested` section.
