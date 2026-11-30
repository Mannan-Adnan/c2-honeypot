#!/usr/bin/env python3
"""
parse_hits.py — turn the two honeypot logs into the deliverable attacker table.

Reads Cowrie's cowrie.json and the Flask trap's honeypot.log (both JSON-lines) and
prints:
  1. a per-IP summary table (Markdown)
  2. every /push "money shot" (IP / User-Agent / payload)
  3. distinct SSH credentials tried, commands run, and files pulled
Also writes attackers.csv for the writeup appendix.

Stdlib only. Usage:
    python3 parse_hits.py \
        --cowrie /home/cowrie/cowrie/var/log/cowrie/cowrie.json \
        --flask  /var/log/flask-honeypot/honeypot.log \
        --csv    attackers.csv

Defaults point at the standard install paths, so on the honeypot you can just run:
    sudo python3 parse_hits.py
"""
import argparse
import csv
import glob
import json
import sys
from collections import defaultdict


def read_jsonl(path):
    """Yield parsed JSON objects from a json-lines file; skip junk lines."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
    except FileNotFoundError:
        print(f"[!] not found, skipping: {path}", file=sys.stderr)


def read_rotated(base):
    """Yield events from the log file plus any rotated siblings.

    Cowrie rotates its JSON log daily into cowrie.json.YYYY-MM-DD, so reading
    only the current file would drop earlier days. This reads base and base.* .
    """
    paths = sorted(set(glob.glob(base) + glob.glob(base + ".*")))
    if not paths:
        paths = [base]  # let read_jsonl emit the not-found notice
    for p in paths:
        yield from read_jsonl(p)


def new_rec():
    return {
        "first": None, "last": None,
        "sensors": set(),           # {"ssh", "http"}
        "ssh_attempts": 0, "ssh_success": 0,
        "http_requests": 0, "http_scans": 0, "pushes": 0,
        "clients": set(),           # SSH client version strings + HTTP User-Agents
        "creds": set(),             # "user/pass" tried over SSH
        "commands": set(),          # commands typed in the fake shell
        "downloads": set(),         # URLs pulled into the honeypot
        "paths": set(),             # HTTP paths probed
    }


def touch_time(rec, ts):
    if not ts:
        return
    if rec["first"] is None or ts < rec["first"]:
        rec["first"] = ts
    if rec["last"] is None or ts > rec["last"]:
        rec["last"] = ts


def main():
    ap = argparse.ArgumentParser(description="Build the honeypot attacker table.")
    ap.add_argument("--cowrie", default="/home/cowrie/cowrie/var/log/cowrie/cowrie.json")
    ap.add_argument("--flask",  default="/var/log/flask-honeypot/honeypot.log")
    ap.add_argument("--csv",    default="attackers.csv")
    args = ap.parse_args()

    ips = defaultdict(new_rec)
    money_shots = []   # list of (ip, ua, body) for every /push hit

    # ---- Cowrie (SSH) ---- (includes rotated cowrie.json.* files)
    for e in read_rotated(args.cowrie):
        ip = e.get("src_ip")
        if not ip:
            continue
        rec = ips[ip]
        rec["sensors"].add("ssh")
        touch_time(rec, e.get("timestamp"))
        eid = e.get("eventid", "")
        if eid == "cowrie.client.version":
            v = e.get("version")
            if v:
                rec["clients"].add(f"SSH:{v}")
        elif eid == "cowrie.login.failed":
            rec["ssh_attempts"] += 1
            rec["creds"].add(f"{e.get('username','')}/{e.get('password','')}")
        elif eid == "cowrie.login.success":
            rec["ssh_attempts"] += 1
            rec["ssh_success"] += 1
            rec["creds"].add(f"{e.get('username','')}/{e.get('password','')} (ACCEPTED)")
        elif eid == "cowrie.command.input":
            cmd = (e.get("input") or "").strip()
            if cmd:
                rec["commands"].add(cmd)
        elif eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            url = e.get("url") or e.get("outfile") or ""
            if url:
                rec["downloads"].add(url)

    # ---- Flask (HTTP) ---- (includes any rotated honeypot.log.* files)
    for e in read_rotated(args.flask):
        ip = e.get("src_ip")
        if not ip:
            continue
        rec = ips[ip]
        rec["sensors"].add("http")
        touch_time(rec, e.get("timestamp"))
        ua = e.get("user_agent")
        if ua and ua != "-":
            rec["clients"].add(f"UA:{ua}")
        path = e.get("path")
        if path:
            rec["paths"].add(f"{e.get('http_method','?')} {path}")
        eid = e.get("eventid", "")
        rec["http_requests"] += 1
        if eid == "flask.scan":
            rec["http_scans"] += 1
        elif eid == "flask.login.failed":
            rec["creds"].add(f"{e.get('username','')}/{e.get('password','')} (web)")
        elif eid == "flask.login.success":
            rec["creds"].add(f"{e.get('username','')}/{e.get('password','')} (web ACCEPTED)")
        elif eid == "flask.push":
            rec["pushes"] += 1
            body = e.get("body", "")
            money_shots.append((ip, ua or "-", body or ""))

    if not ips:
        print("No events parsed. Check the log paths (--cowrie / --flask).")
        return

    # ---- Output 1: per-IP summary ----
    print(f"# Honeypot capture - {len(ips)} distinct source IPs\n")
    print("| Source IP | First seen | Last seen | Sensors | SSH att. (ok) | HTTP req (scan) | /push | Client / User-Agent |")
    print("|-----------|------------|-----------|---------|---------------|-----------------|-------|---------------------|")
    for ip, r in sorted(ips.items(), key=lambda kv: (-kv[1]["pushes"], -kv[1]["ssh_attempts"] - kv[1]["http_requests"])):
        clients = "; ".join(sorted(r["clients"]))[:70] or "-"
        print(f"| {ip} | {r['first'] or '-'} | {r['last'] or '-'} "
              f"| {','.join(sorted(r['sensors']))} "
              f"| {r['ssh_attempts']} ({r['ssh_success']}) "
              f"| {r['http_requests']} ({r['http_scans']}) "
              f"| {r['pushes']} | {clients} |")

    # ---- Output 2: the money shots ----
    print(f"\n## /push hits (the money shot) - {len(money_shots)} total\n")
    if money_shots:
        print("| Source IP | User-Agent | Payload body |")
        print("|-----------|------------|--------------|")
        for ip, ua, body in money_shots:
            body1 = body.replace("|", "\\|").replace("\n", " ")[:200]
            print(f"| {ip} | {ua[:50]} | `{body1}` |")
    else:
        print("_No /push hits captured yet._")

    # ---- Output 3: aggregate intel ----
    all_creds = sorted({c for r in ips.values() for c in r["creds"]})
    all_cmds  = sorted({c for r in ips.values() for c in r["commands"]})
    all_dls   = sorted({d for r in ips.values() for d in r["downloads"]})
    print(f"\n## Distinct SSH/web credentials tried ({len(all_creds)})\n")
    for c in all_creds[:100]:
        print(f"- `{c}`")
    print(f"\n## Distinct commands run in the fake shell ({len(all_cmds)})\n")
    for c in all_cmds[:100]:
        print(f"- `{c}`")
    if all_dls:
        print(f"\n## Files pulled into the honeypot ({len(all_dls)})\n")
        for d in all_dls:
            print(f"- `{d}`")

    # ---- CSV appendix ----
    with open(args.csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["src_ip", "first_seen", "last_seen", "sensors", "ssh_attempts",
                    "ssh_success", "http_requests", "http_scans", "pushes",
                    "clients", "creds_tried", "commands", "downloads", "http_paths"])
        for ip, r in ips.items():
            w.writerow([ip, r["first"], r["last"], ",".join(sorted(r["sensors"])),
                        r["ssh_attempts"], r["ssh_success"], r["http_requests"],
                        r["http_scans"], r["pushes"],
                        " | ".join(sorted(r["clients"])),
                        " | ".join(sorted(r["creds"])),
                        " | ".join(sorted(r["commands"])),
                        " | ".join(sorted(r["downloads"])),
                        " | ".join(sorted(r["paths"]))])
    print(f"\n[OK] wrote {args.csv}")


if __name__ == "__main__":
    main()
