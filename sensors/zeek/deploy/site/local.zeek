# PHANTOM Zeek site policy
# Owner: Amirtha (docs/sensors/zeek.md)
# Note: Verify script paths against the installed zeek/zeek container image tag.

@load policy/tuning/json-logs
@load policy/protocols/conn/community-id-logging
@load policy/misc/capture-loss

# Emit ISO-8601 UTC timestamps while preserving exact raw source timestamps.
redef LogAscii::json_timestamps = JSON::TS_ISO8601;

# Honeynet bridge subnet (BlackSpider lab network).
redef Site::local_nets += { 172.30.99.0/24 };

# Rotate logs hourly in the same /logs directory (not a subdirectory), so
# phantom_ingestion::rotation::read_following_rotation can drain rotated files.
redef Log::default_rotation_interval = 1 hr;
