# Zeek fixtures

Synthetic-lab format fixtures matching Zeek JSON logs (`policy/tuning/json-logs` + `community-id-logging` + `capture-loss`), using RFC 5737 documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and the BlackSpider honeynet subnet (`172.30.99.0/24`).

- `conn.log`: outbound HTTP attempt (`198.51.100.7:80`) and inbound SSH session (`203.0.113.45 -> 172.30.99.10:2222`).
- `dns.log`, `http.log`, `ssl.log`, `ssh.log`, `notice.log`: protocol and notice records (`ssh.log` includes `auth_success` labeled as heuristic by the adapter).
- `capture_loss.log`: degraded (`percent_lost > 0`) and healthy (`percent_lost = 0`) health observations.
- `duplicate.jsonl`: two identical `conn.log` lines with the same `uid`.
- `malformed.jsonl`: malformed JSON, missing `ts`, missing `uid`, invalid IP, and out-of-range port.
