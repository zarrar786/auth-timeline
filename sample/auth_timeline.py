#!/usr/bin/env python3
"""Rebuild a timeline of SSH and sudo events from a Linux auth log.

Usage:
    python3 auth_timeline.py sample/auth.log
"""
import argparse
import csv
import os
import re
from collections import defaultdict

LINE_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+[\d:]+)\s+(?P<host>\S+)\s+(?P<proc>[^:\[]+?)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
FAILED_RE = re.compile(
    r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)
SUDO_RE = re.compile(
    r"(?P<user>\S+)\s+:.*?USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$"
)
FIELDS = ["line", "timestamp", "host", "event", "user", "ip", "method",
          "target", "command", "evidence"]


def parse(path):
    events = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for lineno, raw in enumerate(fh, start=1):
            line = raw.rstrip("\n")
            m = LINE_RE.match(line)
            if not m:
                continue
            msg = m.group("msg")
            base = {"line": lineno, "timestamp": m.group("ts"),
                    "host": m.group("host"), "evidence": line}
            failed = FAILED_RE.search(msg)
            accepted = ACCEPTED_RE.search(msg)
            sudo = SUDO_RE.search(msg) if m.group("proc").strip() == "sudo" else None
            if failed:
                events.append({**base, "event": "failed_login", "user": failed["user"],
                               "ip": failed["ip"], "method": failed["method"]})
            elif accepted:
                events.append({**base, "event": "successful_login", "user": accepted["user"],
                               "ip": accepted["ip"], "method": accepted["method"]})
            elif sudo:
                events.append({**base, "event": "sudo", "user": sudo["user"],
                               "target": sudo["target"], "command": sudo["cmd"].strip()})
    return events


def build_findings(events, threshold):
    findings = []
    fails_by_ip = defaultdict(list)
    for e in events:
        if e["event"] == "failed_login":
            fails_by_ip[e["ip"]].append(e)

    for ip, fails in fails_by_ip.items():
        if len(fails) >= threshold:
            users = ", ".join(sorted({f["user"] for f in fails}))
            findings.append(
                f"- **{ip}**: {len(fails)} failed logins (lines {fails[0]['line']}-{fails[-1]['line']}) "
                f"against: {users}."
            )

    for e in events:
        if e["event"] == "successful_login":
            prior = [f for f in fails_by_ip.get(e["ip"], []) if f["line"] < e["line"]]
            if len(prior) >= threshold:
                findings.append(
                    f"- Line {e['line']}: successful login for **{e['user']}** from {e['ip']} "
                    f"after {len(prior)} failed attempts from the same IP."
                )
        elif e["event"] == "sudo" and e["target"] == "root":
            findings.append(
                f"- Line {e['line']}: **{e['user']}** ran as root, for review: `{e['command']}`."
            )
    return findings


def write_csv(path, events):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(events)


def write_summary(path, events, findings, threshold):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("# Auth timeline summary\n\n")
        fh.write(f"Events parsed: {len(events)}. Flag threshold: {threshold} failed attempts.\n\n")
        fh.write("## Findings\n\n")
        fh.write("\n".join(findings) if findings else "No findings.")
        fh.write("\n")


def main():
    ap = argparse.ArgumentParser(description="Build an event timeline from a Linux auth log.")
    ap.add_argument("logfile")
    ap.add_argument("--outdir", default="output")
    ap.add_argument("--threshold", type=int, default=3,
                    help="failed logins from one IP before it is flagged (default: 3)")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    events = parse(args.logfile)
    findings = build_findings(events, args.threshold)

    csv_path = os.path.join(args.outdir, "timeline.csv")
    summary_path = os.path.join(args.outdir, "summary.md")
    write_csv(csv_path, events)
    write_summary(summary_path, events, findings, args.threshold)
    print(f"Parsed {len(events)} events. Wrote {csv_path} and {summary_path}.")


if __name__ == "__main__":
    main()
