#!/usr/bin/env python3
"""Validate PHANTOM's osquery configuration and verification query catalog.

Read-only static check for environments without osqueryd/osqueryi installed.
"""
import json
import os
import re
import sys

REQUIRED_QUERIES = {"listening_ports", "processes", "iptables"}
ALLOWED_TABLES = {
    "listening_ports": {
        "pid",
        "port",
        "protocol",
        "family",
        "address",
        "fd",
        "socket",
        "path",
        "net_namespace",
    },
    "processes": {
        "pid",
        "name",
        "path",
        "cmdline",
        "state",
        "uid",
        "gid",
        "euid",
        "egid",
        "suid",
        "sgid",
        "on_disk",
        "wired_size",
        "resident_size",
        "total_size",
        "user_time",
        "system_time",
        "disk_bytes_read",
        "disk_bytes_written",
        "start_time",
        "parent",
        "pgroup",
        "threads",
        "nice",
        "cgroup_path",
    },
    "iptables": {
        "filter_name",
        "chain",
        "policy",
        "target",
        "protocol",
        "src_ip",
        "src_mask",
        "iniface",
        "iniface_mask",
        "dst_ip",
        "dst_mask",
        "outiface",
        "outiface_mask",
        "match",
        "packets",
        "bytes",
        "src_port",
        "dst_port",
    },
}
FORBIDDEN_SQL = re.compile(r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|ATTACH|DETACH|PRAGMA)\b", re.IGNORECASE)


def check_sql_read_only(sql: str, label: str) -> list[str]:
    errors = []
    stripped = sql.strip()
    if not stripped.upper().startswith("SELECT "):
        errors.append(f"{label}: SQL must be a SELECT query")
    if FORBIDDEN_SQL.search(stripped):
        errors.append(f"{label}: forbidden write/pragma SQL keyword detected")
    if not stripped.endswith(";"):
        errors.append(f"{label}: SQL should end with semicolon")
    return errors


def validate_osquery_conf(conf_path: str) -> list[str]:
    errors = []
    with open(conf_path, encoding="utf-8") as f:
        conf = json.load(f)

    options = conf.get("options", {})
    if options.get("logger_plugin") != "filesystem":
        errors.append("options.logger_plugin must be 'filesystem'")
    if options.get("logger_path") != "/var/log/osquery":
        errors.append("options.logger_path must be '/var/log/osquery'")
    if options.get("utc") is not True:
        errors.append("options.utc must be true")

    schedule = conf.get("schedule", {})
    if set(schedule.keys()) != REQUIRED_QUERIES:
        errors.append(
            f"schedule keys must be exactly {sorted(REQUIRED_QUERIES)}, got {sorted(schedule.keys())}"
        )

    for name, entry in schedule.items():
        if not isinstance(entry, dict):
            errors.append(f"schedule.{name} must be an object")
            continue
        interval = entry.get("interval")
        if not isinstance(interval, int) or interval <= 0:
            errors.append(f"schedule.{name}.interval must be a positive integer")
        sql = entry.get("query", "")
        errors.extend(check_sql_read_only(sql, f"schedule.{name}"))

    # Spot-check referenced unqualified/aliased columns for single-table queries
    for name in ("processes", "iptables"):
        if name in schedule:
            sql = schedule[name].get("query", "")
            m = re.match(r"^\s*SELECT\s+(.*?)\s+FROM\s+(\w+)", sql, re.IGNORECASE)
            if not m:
                errors.append(f"schedule.{name}: unexpected SQL shape")
            else:
                cols_raw, table = m.group(1), m.group(2)
                if table != name:
                    errors.append(f"schedule.{name}: expected FROM {name}, got {table}")
                cols = {c.strip().split()[-1] for c in cols_raw.split(",")}
                unknown = cols - ALLOWED_TABLES[name]
                if unknown:
                    errors.append(f"schedule.{name}: unknown osquery columns {sorted(unknown)}")

    return errors


def validate_verification_queries(path: str) -> list[str]:
    errors = []
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    queries = data.get("queries", {})
    if set(queries.keys()) != {"listening", "processes", "iptables"}:
        errors.append("verification-queries.json must define listening, processes, and iptables")
    for qid, spec in queries.items():
        sql = spec.get("sql", "")
        errors.extend(check_sql_read_only(sql, f"verification.{qid}"))
    return errors


def main(argv: list[str]) -> int:
    base = os.path.dirname(os.path.abspath(__file__))
    conf = argv[1] if len(argv) > 1 else os.path.join(base, "osquery.conf")
    vq = argv[2] if len(argv) > 2 else os.path.join(base, "verification-queries.json")
    errors = validate_osquery_conf(conf) + validate_verification_queries(vq)
    if errors:
        for e in errors:
            print(f"FAIL  {e}", file=sys.stderr)
        return 1
    print("PASS  osquery.conf and verification-queries.json validated")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
