#!/usr/bin/env python3
"""Check a Wazuh ossec.conf against PHANTOM's integration rules.

Usage: check_ossec_conf.py {agent|manager} OSSEC_CONF [--kernel-dup-silenced]

Rules (architecture §5.2.2, docs/sensors/wazuh.md):
  agent   - active response disabled
          - no <localfile> for Suricata eve.json or Sysmon (one ingestion path)
          - /var/log/ufw.log collected, and not also via another kernel-log source
            (kern.log, syslog, messages, journald) unless --kernel-dup-silenced says
            a level-0 rule silences the duplicates
          - at least one syscheck directory; manager address is not the placeholder
  manager - no enabled <active-response> binding
          - jsonout_output yes (alerts.json is what PHANTOM reads)

Exit 0 when every check passes, 1 when any fails, 2 on usage or parse errors.
Read-only: the file is never modified.
"""
import re
import sys
import xml.etree.ElementTree as ET

KERNEL_SOURCES = ("/var/log/kern.log", "/var/log/syslog", "/var/log/messages")


def load(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    # ossec.conf may hold several <ossec_config> roots and an XML declaration.
    text = re.sub(r"<\?xml[^>]*\?>", "", text)
    return ET.fromstring("<root>" + text + "</root>")


def texts(root, path):
    return [(e.text or "").strip() for e in root.findall(path)]


def check_agent(root, kernel_dup_silenced):
    results = []
    ar = texts(root, "./ossec_config/active-response/disabled")
    results.append(("active response disabled", bool(ar) and all(v == "yes" for v in ar)))

    locs = []
    for lf in root.findall("./ossec_config/localfile"):
        fmt = (lf.findtext("log_format") or "").strip()
        loc = (lf.findtext("location") or "").strip()
        locs.append((fmt, loc))
    forbidden = [loc for fmt, loc in locs if "eve.json" in loc.lower() or "sysmon" in loc.lower()]
    results.append(("no Suricata/Sysmon <localfile> (" + (", ".join(forbidden) or "none") + ")", not forbidden))

    has_ufw = any(loc == "/var/log/ufw.log" for _, loc in locs)
    results.append(("collects /var/log/ufw.log", has_ufw))
    dup = [loc or fmt for fmt, loc in locs if loc in KERNEL_SOURCES or fmt == "journald"]
    if has_ufw and dup and not kernel_dup_silenced:
        results.append(("UFW lines collected once (also read via: " + ", ".join(dup) + ")", False))
    else:
        results.append(("UFW lines collected once", True))

    results.append(("syscheck watches at least one directory", bool(texts(root, "./ossec_config/syscheck/directories"))))
    addrs = texts(root, "./ossec_config/client/server/address")
    results.append(("manager address set", bool(addrs) and "MANAGER_ADDRESS" not in addrs))
    return results


def check_manager(root):
    enabled = [ar for ar in root.findall("./ossec_config/active-response") if ar.find("command") is not None
               and (ar.findtext("disabled") or "no").strip() != "yes"]
    jsonout = texts(root, "./ossec_config/global/jsonout_output")
    return [
        ("no enabled <active-response> binding (%d found)" % len(enabled), not enabled),
        ("jsonout_output yes", "yes" in jsonout),
    ]


def main(argv):
    args = [a for a in argv[1:] if not a.startswith("--")]
    flags = {a for a in argv[1:] if a.startswith("--")}
    if len(args) != 2 or args[0] not in ("agent", "manager") or flags - {"--kernel-dup-silenced"}:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        root = load(args[1])
    except (OSError, ET.ParseError) as e:
        print("error: cannot read %s: %s" % (args[1], e), file=sys.stderr)
        return 2
    results = check_agent(root, "--kernel-dup-silenced" in flags) if args[0] == "agent" else check_manager(root)
    for name, ok in results:
        print(("PASS  " if ok else "FAIL  ") + name)
    return 0 if all(ok for _, ok in results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
