# MISP fixtures

**Provenance: hand-written, not recorded.** No MISP instance was available.
They follow the reply shape of `POST /attributes/restSearch` with
`"returnFormat": "json"` as used in docs/sensors/misp.md. Addresses and
domains are documentation values. Record real replies from the team's MISP
(one matched, one unmatched) and replace these before calling the client `verified`.

| File | Case |
|---|---|
| `restsearch-matched.json` | Two attributes for `198.51.100.7` in two events, plus one loose match for a different value that must be ignored |
| `restsearch-unmatched.json` | No attributes |
| `restsearch-empty-array.json` | Older/alternative empty reply: `"response": []` |
| `restsearch-malformed.json` | `Attribute` is not an array |
| `error-401.json` | Body returned with an invalid API key |
