#!/usr/bin/env python3
"""Community ID v1 for a TCP/UDP flow (https://github.com/corelight/community-id-spec).

Usage: community_id.py PROTO SRC_IP SRC_PORT DST_IP DST_PORT [SEED]
Used to build Arkime link fixtures and to cross-check Suricata's community_id.
"""
import base64, hashlib, ipaddress, struct, sys

PROTO = {"tcp": 6, "udp": 17}


def community_id(proto, sip, sport, dip, dport, seed=0):
    s, d = ipaddress.ip_address(sip).packed, ipaddress.ip_address(dip).packed
    if (s, sport) > (d, dport):
        s, d, sport, dport = d, s, dport, sport
    data = struct.pack("!H", seed) + s + d + struct.pack("!BB", PROTO[proto], 0) + struct.pack("!HH", sport, dport)
    return "1:" + base64.b64encode(hashlib.sha1(data).digest()).decode()


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) not in (5, 6) or a[0] not in PROTO:
        sys.exit(__doc__.strip().splitlines()[2])
    print(community_id(a[0], a[1], int(a[2]), a[3], int(a[4]), int(a[5]) if len(a) == 6 else 0))
