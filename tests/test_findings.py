#!/usr/bin/env python3
"""
Sentinel Engram — test of the phase `findings` (cyber-sentinel#236, P7).

Starts an empty Cortex of the pinned version in a container, fills it and the
state database through the functions of the sync worker, and compares what
the rules find: one case and the counter-examples per rule. Nothing is sent
to Cyber Sentinel, no real data is used, the container is removed.

  python3 -m venv ~/engram_test_venv
  ~/engram_test_venv/bin/pip install -r config/sync/requirements.txt
  ~/engram_test_venv/bin/python tests/test_findings.py

Needs docker. Exit code = number of failed checks.
"""
import datetime as dt
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = re.search(r'image_synapse_cortex: "[^@"]+@(sha256:[0-9a-f]+)"',
                  (ROOT / "ansible/group_vars/all/all_servers.yml").read_text())[1]
DAY = 86400_000
NOW = int(time.time() * 1000)

LISTS = {  # url -> (domains at the first import, domains added 10 days ago)
    "https://hole.cert.pl/domains/v2/domains.txt": (["gap.example", "old-listed.example", "bad-list.example"], ["later.example"]),
    "https://phishing.army/download/phishing_army_blocklist_extended.txt": (["gap.example", "mal.example"], ["young.example"]),
    "https://lists.cyberhost.uk/malware.txt": (["one-list.example"], ["old-listed.example"]),
    "https://ads.test/big.txt": (["ads1.example", "ads2.example", "ads3.example", "x1.example", "x2.example"], []),
    "https://ads.test/twin-a.txt": (["ads1.example", "ads2.example"], []),
    "https://ads.test/twin-b.txt": (["ads1.example"], []),
    "https://ads.test/own.txt": (["ads4.example", "listed-friend.example"], []),
    "https://ads.test/parent.txt": (["tracker.example"], []),
    "https://other.test/malicious.txt": (["nobody.example"], []),
}
HOME = {  # fqdn -> first seen, last seen (days ago), address
    "friend.example": (100, 2, "9.9.9.1"),       # neighbour
    "past.example": (150, 120, "9.9.9.1"),       # not asked for in 90 days
    "listed-friend.example": (50, 2, "9.9.9.1"), # on a list already
    "home-lan.example": (50, 2, "10.1.2.3"),  # private address
    "gone.example": (100, 2, "9.9.9.3"),         # the address was shared long ago
    "ads1.example": (50, 1, "9.9.8.1"), "ads2.example": (50, 1, "9.9.8.1"),
    "ads3.example": (50, 1, "9.9.8.1"), "ads4.example": (50, 1, "9.9.8.1"),
    "sub.tracker.example": (50, 1, "9.9.8.1"),
    "later.example": (40, 3, "9.9.8.2"),         # asked for before it was listed
    "young.example": (5, 3, "9.9.8.2"),          # asked for only after that
    "old-listed.example": (40, 3, "9.9.8.2"),    # on another list from the start
    "one-list.example": (40, 3, "9.9.8.3"),
    "gap.example": (40, 3, "9.9.8.3"),
    "mal.example": (40, 3, "9.9.9.1"),
    "6.example": (40, 3, "2620:fe::9"),          # neighbour over IPv6
    **{f"cdn{i}.example": (40, 3, "9.9.9.2") for i in range(12)},
}
VERDICTS = {  # fqdn -> (score, malicious), address
    "mal.example": ((4, True), "9.9.9.1"), "mal2.example": ((4, True), "9.9.9.2"),
    "mal3.example": ((5, True), "10.1.2.3"), "mal6.example": ((5, True), "2620:fe::9"),
    "gap.example": ((1, False), "9.9.8.3"), "one-list.example": ((1, False), "9.9.8.3"),
}
OLD_BAD = ("mal.example", "9.9.9.3", 200)  # the malicious domain left this address

EXPECTED = {
    ("neighbour", "friend.example"): {"neighbours": ["mal.example"]},
    ("neighbour", "6.example"): {"neighbours": ["mal6.example"]},
    ("listed_later", "later.example"): {"lists": ["hole_cert_domains"]},
    ("verdict_gap", "gap.example"): {"lists": ["hole_cert_domains", "phishing_phishing_army_blocklist_extended"], "score": 1},
    ("idle_list", "ads_twin_a"): {"domains": 2, "days": 90},
    ("idle_list", "ads_twin_b"): {"domains": 1, "days": 90},
}

failed = 0


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {name}{'' if ok else ': ' + str(detail)}")


def ago(days):
    return NOW - int(days * DAY)


def main():
    password = secrets.token_hex(16)
    name = f"engram-findings-test-{secrets.token_hex(3)}"
    subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::4443",
                    "-e", f"SYN_CORTEX_AUTH_PASSWD={password}", f"vertexproject/synapse-cortex@{IMAGE}"],
                   check=True, stdout=subprocess.DEVNULL)
    try:
        port = subprocess.run(["docker", "port", name, "4443"], check=True, capture_output=True, text=True).stdout.strip().rsplit(":", 1)[1]
        with tempfile.TemporaryDirectory() as tmp:
            urls = Path(tmp, "lists.txt")
            urls.write_text("\n".join(LISTS) + "\n")
            os.environ.update(CORTEX_URL=f"https://127.0.0.1:{port}", SYNAPSE_SYNC_USER="root",
                              SYNAPSE_SYNC_PASSWORD=password, STATE_DIR=tmp, BLOCKLIST_FILE=str(urls))
            sys.path.insert(0, str(ROOT / "config/sync"))
            sys.dont_write_bytecode = True
            import engram_sync as w
            cortex = w.Cortex(w.CORTEX_URL, w.CORTEX_USER, w.CORTEX_PASS)
            for _ in range(60):
                try:
                    cortex.ping()
                    break
                except (w.SyncError, w.requests.RequestException):
                    time.sleep(1)
            state = w.State(os.path.join(tmp, "engram_state.db"))
            fill(w, cortex, state)
            run(w, cortex, state)
    finally:
        subprocess.run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f"{'FAIL' if failed else 'PASS'}: {failed} failed check(s)")
    return failed


def fill(w, cortex, state):
    def dns(fqdn, ip, first, last):
        cortex.call(w.STORM_DNS_A_BATCH if ":" not in ip else w.STORM_DNS_AAAA_BATCH,
                    {"rows": [{"fqdn": fqdn, "ip": ip, "seen": [ago(first), ago(last)]}]})
    for fqdn, (first, last, ip) in HOME.items():
        cortex.call(w.STORM_DNS_FQDN, {"rows": [{"fqdn": fqdn, "seen": [ago(first), ago(last)]}]})
        dns(fqdn, ip, first, last)
    for fqdn, ((score, bad), ip) in VERDICTS.items():
        tags = w.verdict_tags({"threat_score": score, "is_malicious": bad, "providers": ["VirusTotal"]})
        cortex.call(w.storm_verdict_fqdn(len(tags)), {"fqdn": fqdn, "seen": [ago(3), ago(3)], "data": {},
                                                      **{f"t{i}": t for i, t in enumerate(tags)}})
        dns(fqdn, ip, 3, 3)
    dns(OLD_BAD[0], OLD_BAD[1], OLD_BAD[2], OLD_BAD[2] - 1)

    # Both imports go through refresh_list(), with a made-up download and clock.
    content, clock = {}, {}
    def fetch(url, dest):
        data = "\n".join(content[url]).encode()
        dest.write(data)
        dest.flush()
        return w.hashlib.sha256(data).hexdigest()
    real_fetch, real_time = w.fetch_list, w.time.time
    w.fetch_list, w.time.time = fetch, lambda: clock["now"]
    try:
        for days, part in ((60, 0), (10, 1)):
            clock["now"] = ago(days) / 1000
            for slug, url in w.load_sources():
                content[url] = [d for p in LISTS[url][:part + 1] for d in p]
                w.refresh_list(state, slug, url)
    finally:
        w.fetch_list, w.time.time = real_fetch, real_time


def run(w, cortex, state):
    found = {(f["rule"], f["subject"]): f["facts"] for f in w.collect_findings(cortex, state)}
    check("exactly the expected findings", set(found) == set(EXPECTED),
          f"missing {sorted(set(EXPECTED) - set(found))}, too many {sorted(set(found) - set(EXPECTED))}")
    for key, facts in EXPECTED.items():
        got = found.get(key, {})
        check(f"facts of {key[0]} {key[1]}", facts.items() <= got.items(), got)
    day = dt.datetime.fromtimestamp(ago(10) / 1000, dt.timezone.utc).date().isoformat()
    check("listed_on is the day of the import", found.get(("listed_later", "later.example"), {}).get("listed_on") == day, found)

    # Handing in, with the database connection replaced.
    calls, broken = [], [True]
    class Pg:
        def __enter__(self): return self
        def __exit__(self, *exc): return False
        def execute(self, sql, params):
            if broken[0]:
                raise w.psycopg.OperationalError("down")
            calls.append(json.loads(params[0])["findings"])
            return self
        def fetchone(self): return [{"new": len(calls[-1]), "known": 0, "refused": 0}]
    class Tunnel(Pg):
        connect = staticmethod(lambda *a: Pg())
    w.PgTunnel = Tunnel
    w.phase_findings(cortex, state)
    check("without a password nothing is handed in", not calls, calls)
    w.CS_PG_WRITER_PASSWORD = "x"
    try:
        w.phase_findings(cortex, state)
    except w.psycopg.Error:
        pass
    left = state.db.execute("SELECT count(*) FROM findings").fetchone()[0]
    check("a failed run marks nothing as handed in", left == 0, left)
    broken[0] = False
    w.MAX_SUBMIT = 4
    for _ in range(3):
        w.phase_findings(cortex, state)
    check("each finding is handed in once, at most MAX_SUBMIT in one run", [len(c) for c in calls] == [4, 2, 0]
          and len({(f["rule"], f["subject"]) for c in calls for f in c}) == 6, [len(c) for c in calls])


if __name__ == "__main__":
    sys.exit(main())
