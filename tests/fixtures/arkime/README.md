# Arkime fixtures

`sessions.jsonl` holds network flows from the demo scenario (documentation and
lab addresses) with their Community IDs, computed by
`sensors/arkime/tools/community_id.py` (checked against the Community ID spec's
published test vector). Each line also holds the link the builder must produce
with base URL `https://arkime.lab.example:8005` and the default 60 s window.

**Not recorded from Arkime.** No Arkime instance was available. Expected links
follow the format in docs/sensors/arkime.md, which itself says to verify the
`communityId` field name and time parameters on the deployed version.
