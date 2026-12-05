#!/usr/bin/env python3
"""Render config-phantom.ini.template from environment variables.

Usage: render_config.py OUTPUT_FILE

Every ${VAR} must be set and valid; nothing is defaulted or guessed. The output
contains ARKIME_PASSWORD_SECRET, so it is written with mode 600 and must never
be committed (it is git-ignored).
"""
import ipaddress
import os
import re
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "config-phantom.ini.template")


def _search_url(v):
    u = urlsplit(v)
    if u.scheme not in ("http", "https") or not u.hostname:
        return "must be an http(s) URL"
    if u.username or u.password:
        return "must not contain credentials (configure them in Arkime, not in the URL)"
    return None


def _iface(v):
    return None if re.fullmatch(r"[A-Za-z0-9._-]{1,15}", v) else "not an interface name"


def _abs_path(v):
    return None if v.startswith("/") and "\n" not in v and ".." not in v.split("/") else "must be an absolute path"


def _free_space(v):
    return None if re.fullmatch(r"[0-9]{1,5}(%)?", v) and v not in ("0", "0%") else "must be GB (e.g. 20) or a percentage (e.g. 10%)"


def _view_host(v):
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return "must be an IP address"
    return "must be one address, not all interfaces" if ip.is_unspecified else None


def _capture_net(v):
    try:
        net = ipaddress.ip_network(v, strict=True)
    except ValueError:
        return "must be a network in CIDR form with no host bits (e.g. 172.30.99.0/24)"
    if net.prefixlen < 8:
        return "is wider than /8; that would capture unrelated traffic"
    return None


def _max_file_size(v):
    return None if re.fullmatch(r"[0-9]{1,3}", v) and 1 <= int(v) <= 100 else "must be a whole number of GB from 1 to 100"


def _rotate_index(v):
    return None if v in ("hourly", "daily", "weekly", "monthly") else "must be hourly, daily, weekly or monthly"


def _secret(v):
    if len(v) < 16:
        return "must be at least 16 characters"
    if "change" in v.lower() or "example" in v.lower():
        return "looks like a placeholder"
    return None


RULES = {
    "ARKIME_SEARCH_URL": _search_url,
    "ARKIME_INTERFACE": _iface,
    "ARKIME_CAPTURE_NET": _capture_net,
    "ARKIME_MAX_FILE_SIZE_G": _max_file_size,
    "ARKIME_ROTATE_INDEX": _rotate_index,
    "ARKIME_PCAP_DIR": _abs_path,
    "ARKIME_FREE_SPACE": _free_space,
    "ARKIME_VIEW_HOST": _view_host,
    "ARKIME_PASSWORD_SECRET": _secret,
}


def render(template, env):
    names = set(re.findall(r"\$\{([A-Z0-9_]+)\}", template))
    unknown = names - set(RULES)
    if unknown:
        raise ValueError("template uses unknown variables: " + ", ".join(sorted(unknown)))
    errors = []
    for n in sorted(names):
        v = env.get(n)
        if v is None or v == "":
            errors.append("%s is not set" % n)
            continue
        if "\n" in v or "\r" in v:
            errors.append("%s contains a newline" % n)
            continue
        problem = RULES[n](v)
        if problem:
            errors.append("%s %s" % (n, problem))
    if errors:
        raise ValueError("; ".join(errors))
    return re.sub(r"\$\{([A-Z0-9_]+)\}", lambda m: env[m.group(1)], template)


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    with open(TEMPLATE, encoding="utf-8") as f:
        template = f.read()
    try:
        out = render(template, os.environ)
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    fd = os.open(argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(out)
    os.chmod(argv[1], 0o600)
    print("wrote %s (mode 600)" % argv[1])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
