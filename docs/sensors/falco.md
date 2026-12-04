# Falco: container runtime detection

**Owner:** Kesivarshni · **Priority:** P2 · **Architecture:** [§5.2](../PHANTOM_Complete_Architecture.md#52-sensor-integration-engine)

Falco watches kernel events and raises alerts when containers do something suspicious. In PHANTOM it covers the container boundary, which neither BlackSpider (inside the honeypot) nor Sysmon (other hosts) sees: sensitive host files, unexpected privileges, signs of a container escape.

## Deploy

1. Install Falco on the lab VM host from the official packages, or run the `falcosecurity/falco` image. Use the modern eBPF driver. Follow Falco's least-privilege deployment guide for the exact capabilities, and record them as a deployment exception. *Verify* architecture support for the target board.
2. In `falco.yaml`, write JSON alerts to a file and configure no response outputs:
   ```yaml
   json_output: true
   json_include_output_property: true
   file_output:
     enabled: true
     keep_alive: false
     filename: /var/log/falco/events.json
   ```
   Do not enable `program_output`, Falcosidekick or Falco Talon. PHANTOM's controller is the only component that acts.
3. Tune for the honeypot. An attacker's shell inside the BlackSpider honeypot is expected, so add an exception for that container in `/etc/falco/rules.d/phantom.yaml`:
   ```yaml
   - rule: Terminal shell in container
     exceptions:
       - name: phantom_honeypot
         fields: [container.name]
         comps: [=]
         values:
           - [honeypot]
     override:
       exceptions: append
   ```
   *Verify* the rule name in your installed ruleset and the honeypot's actual container name (`docker ps`). Keep every other rule active for the honeypot container: escape and host-file rules are exactly what you want to see there.
4. Check it works: start a shell in a **non-honeypot** lab container (`docker exec -it <container> sh`) and confirm an alert in `events.json`. Then SSH into the honeypot and confirm no shell alert appears.

## Adapter

Each line is a JSON object with `time`, `rule`, `priority`, `output`, `output_fields`, `tags`, `hostname` and `source`.

| Falco field | PHANTOM field |
|---|---|
| `rule` | `rule.name` |
| `priority` | `rule.severity` |
| `tags` | `data.tags` (may include MITRE tags; keep for P3) |
| `output_fields["proc.pid"]`, `["proc.name"]`, `["proc.cmdline"]`, `["proc.exepath"]` | `process.*` |
| `output_fields["container.id"]`, `["container.name"]` | `process.container_id`, `data.container_name` |

- `event_type` is `runtime_alert`, `evidence_type` is `observed` (the rule fired). The rule's name is Falco's interpretation.
- Dedup key: hash of `time` + `rule` + `output_fields`.
- Health: Falco process running, last alert time, and dropped-event warnings in Falco's own log.
- Fixtures: a shell-in-container alert from a non-honeypot container, and a sensitive-file-read alert.
