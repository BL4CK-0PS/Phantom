#!/usr/bin/env python3
"""Static validator for PHANTOM Falco configuration and rule tuning files.

Dependency-free check for environments without Falco or PyYAML installed.
Verifies JSON file output, ISO-8601 timestamps, disabled response outputs,
the BlackSpider honeypot shell exception, and read-only PHANTOM detection rules.
"""
import os
import re
import sys

VALID_PRIORITIES = {
    "EMERGENCY",
    "ALERT",
    "CRITICAL",
    "ERROR",
    "WARNING",
    "NOTICE",
    "INFORMATIONAL",
    "INFO",
    "DEBUG",
}


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:idx]
    return line


def _parse_scalar(raw: str):
    val = raw.strip()
    if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
        return val[1:-1]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return val


def validate_falco_yaml(path: str) -> list[str]:
    errors: list[str] = []
    with open(path, encoding="utf-8") as f:
        lines = f.readlines()

    top_scalars: dict[str, object] = {}
    sections: dict[str, dict[str, object]] = {}
    current_section: str | None = None

    for raw_line in lines:
        cleaned = _strip_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.lstrip(" ")
        if stripped.startswith("- "):
            continue
        if ":" not in stripped:
            continue
        key, rest = stripped.split(":", 1)
        key = key.strip()
        rest = rest.strip()
        if indent == 0:
            if rest:
                top_scalars[key] = _parse_scalar(rest)
                current_section = None
            else:
                current_section = key
                sections.setdefault(current_section, {})
        elif indent == 2 and current_section is not None and rest:
            sections[current_section][key] = _parse_scalar(rest)

    if top_scalars.get("json_output") is not True:
        errors.append("falco.yaml: json_output must be true")
    if top_scalars.get("json_include_output_property") is not True:
        errors.append("falco.yaml: json_include_output_property must be true")
    if top_scalars.get("time_format_iso_8601") is not True:
        errors.append("falco.yaml: time_format_iso_8601 must be true")

    engine = sections.get("engine", {})
    if engine.get("kind") != "modern_ebpf":
        errors.append("falco.yaml: engine.kind must be 'modern_ebpf'")

    file_out = sections.get("file_output", {})
    if file_out.get("enabled") is not True:
        errors.append("falco.yaml: file_output.enabled must be true")
    if file_out.get("filename") != "/var/log/falco/events.json":
        errors.append("falco.yaml: file_output.filename must be '/var/log/falco/events.json'")

    for forbidden_out in ("program_output", "http_output", "grpc", "grpc_output"):
        sec = sections.get(forbidden_out, {})
        if sec.get("enabled") is True:
            errors.append(
                f"falco.yaml: {forbidden_out}.enabled must be false (Falco is detection-only)"
            )

    return errors


def validate_phantom_rules(path: str) -> list[str]:
    errors: list[str] = []
    with open(path, encoding="utf-8") as f:
        content = f.read()

    # Check honeypot shell exception on "Terminal shell in container".
    shell_override = re.search(
        r"-\s*rule:\s*Terminal shell in container\b(.*?)(?=\n-\s*rule:|\Z)",
        content,
        re.DOTALL,
    )
    if not shell_override:
        errors.append("rules.d/phantom.yaml: missing exception override for 'Terminal shell in container'")
    else:
        block = shell_override.group(1)
        if "phantom_honeypot" not in block or "container.name" not in block or "honeypot" not in block:
            errors.append(
                "rules.d/phantom.yaml: 'Terminal shell in container' exception must match container.name=honeypot"
            )
        if "exceptions: append" not in block:
            errors.append(
                "rules.d/phantom.yaml: 'Terminal shell in container' override must use exceptions: append"
            )

    # Check custom PHANTOM rules have valid priorities and non-empty condition/output/tags.
    rule_blocks = re.split(r"(?m)^-\s*rule:\s*", content)[1:]
    custom_rules = [b for b in rule_blocks if not b.strip().startswith("Terminal shell in container")]
    if len(custom_rules) < 2:
        errors.append("rules.d/phantom.yaml: expected at least 2 PHANTOM runtime detection rules")

    for block in custom_rules:
        name = block.splitlines()[0].strip()
        prio_match = re.search(r"(?m)^\s*priority:\s*(\S+)", block)
        if not prio_match:
            errors.append(f"rules.d/phantom.yaml: rule {name!r} missing priority")
        else:
            prio = prio_match.group(1).strip().strip("\"'").upper()
            if prio not in VALID_PRIORITIES:
                errors.append(f"rules.d/phantom.yaml: rule {name!r} has invalid priority {prio!r}")
        for required_key in ("desc:", "condition:", "output:", "tags:"):
            if required_key not in block:
                errors.append(f"rules.d/phantom.yaml: rule {name!r} missing {required_key}")

    return errors


def main(argv: list[str]) -> int:
    base = os.path.dirname(os.path.abspath(__file__))
    conf = argv[1] if len(argv) > 1 else os.path.join(base, "falco.yaml")
    rules = argv[2] if len(argv) > 2 else os.path.join(base, "rules.d", "phantom.yaml")
    errors = validate_falco_yaml(conf) + validate_phantom_rules(rules)
    if errors:
        for e in errors:
            print(f"FAIL  {e}", file=sys.stderr)
        return 1
    print("PASS  falco.yaml and rules.d/phantom.yaml validated")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
