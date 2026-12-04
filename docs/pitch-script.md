# PHANTOM pitch script

**Length:** about 7 minutes at a normal speaking pace · **Speakers:** each owner presents their own tools · **Source:** [architecture](PHANTOM_Complete_Architecture.md)

## Rules for presenters

- **Only say what the demo shows working.** If a component isn't finished, cut its section. The timings below leave room for that.
- **Benchmark numbers come from measurements only.** Fill each `[MEASURED: …]` from the [benchmark plan](#benchmark-plan). If a measurement is missing on the day, say "we're measuring that next" instead of estimating.
- `[ON SCREEN: …]` lines are cues for whoever drives the laptop.

| # | Section | Speaker | Time |
|---:|---|---|---|
| 1 | Intro | Kishanth | 0:00–0:45 |
| 2 | Firewalls | Dharshan | 0:45–1:20 |
| 3 | BlackSpider | Kishanth | 1:20–2:05 |
| 4 | Wazuh | Dharshan | 2:05–2:30 |
| 5 | Suricata | Dharshan | 2:30–2:55 |
| 6 | Zeek | Amirtha | 2:55–3:20 |
| 7 | osquery | Kesivarshni | 3:20–3:45 |
| 8 | Sysmon | Amirtha | 3:45–4:05 |
| 9 | Falco | Kesivarshni | 4:05–4:30 |
| 10 | MISP | Dharshan | 4:30–4:55 |
| 11 | Arkime | Dharshan | 4:55–5:20 |
| 12 | Raspberry Pi vs BeagleBone Black | Kishanth | 5:20–6:25 |
| 13 | Closing | Kishanth | 6:25–7:00 |

---

## 1. Intro (Kishanth)

`[ON SCREEN: PHANTOM title and tagline]`

> An attacker breaks into a server. Within minutes they've left traces in a dozen places: a login, a command, a blocked connection, a network alert, a changed file. Every security tool sees one piece. Nobody sees the story.
>
> So we built PHANTOM. It gives intruders a fake company to break into, with fake servers, fake users and fake passwords. Then it connects everything they do into one investigation, where every claim links back to its evidence.
>
> I'm Kishanth, and with me are Dharshan, Amirtha and Kesivarshni. Our tagline is simple: make the suspicious visible, make the evidence connected. Here's how.

## 2. Firewalls (Dharshan)

`[ON SCREEN: two-firewall diagram, architecture §11.4]`

> Before we invite an attacker in, we make sure they can't get out. Our decoy runs attacker commands for real, so it sits behind two firewalls. BlackSpider's egress firewall drops every packet the decoy tries to send out. UFW locks down the host itself.
>
> We also handled a trap many setups miss: ports published by Docker skip UFW completely. So we filter them in Docker's own firewall chain, and we prove it by testing from a second machine.
>
> And a blocked packet isn't just dropped. It's logged, and it becomes evidence.

## 3. BlackSpider (Kishanth)

`[ON SCREEN: attacker SSH session on the left, PHANTOM timeline on the right]`

> This is BlackSpider, our SSH honeypot, written in Rust. When the attacker logs in, every command is recorded before it runs. Every system call behind it is traced. Every attempt to reach the internet is caught, even though it fails.
>
> A rule engine turns that into detections mapped to MITRE ATT&CK. A machine-learning model guesses the attacker's next move. We keep those two apart. A detection is a conclusion drawn from evidence. A prediction is a guess, and PHANTOM always labels it as one.

## 4. Wazuh (Dharshan)

`[ON SCREEN: a decoy-file change in the investigation]`

> On every lab host, a Wazuh agent watches logs and files. If someone touches a decoy file, we know. Wazuh also collects the firewall's block messages.
>
> One feature we turned off on purpose: Wazuh's automatic response. If a sensor blocked the attacker on its own, the trap would close and nothing would be audited. In PHANTOM, only one component may change the lab, and it records every decision.

## 5. Suricata (Dharshan)

`[ON SCREEN: Suricata alert in the evidence panel]`

> Suricata watches the lab network for known attack signatures, and we added rules of our own. Here's the trick: no legitimate user ever talks to a decoy, so any traffic to or from one deserves an alert.
>
> Suricata only alerts; it never blocks. It also stamps each connection with a Community ID, a fingerprint we use to join evidence across tools.

## 6. Zeek (Amirtha)

`[ON SCREEN: Zeek record and Suricata alert linked in the graph]`

> Where Suricata asks "is this bad?", Zeek asks "what actually happened?" It writes a clean record of every connection, DNS lookup and SSH handshake.
>
> Because Zeek uses the same Community ID, PHANTOM lines up the Zeek record and the Suricata alert for the same connection automatically. And where Zeek is only guessing, like whether an encrypted SSH login succeeded, we label it as a guess.

## 7. osquery (Kesivarshni)

`[ON SCREEN: controller action with its verification result]`

> osquery lets us ask a host questions in SQL: what's listening, what's running, which firewall rules are active.
>
> We use it for evidence, and for something more important: proof. When PHANTOM changes the lab, osquery checks that the change really happened. If it can't confirm it, PHANTOM records the action as failed or uncertain. Never as a success.

## 8. Sysmon (Amirtha)

`[ON SCREEN: process tree from a synthetic host]`

> BlackSpider sees the commands inside the honeypot. Sysmon covers the other machines in our fake company. It records every process that starts and every connection it makes, with an ID that follows each process for its whole life. If an attacker moves sideways, we can still follow them.

## 9. Falco (Kesivarshni)

`[ON SCREEN: Falco runtime alert]`

> Falco watches the wall between containers and the host. Inside the honeypot, an attacker's shell is expected; that's the trap working, so we tuned those alerts out. What we keep are the signals that matter: reaching for sensitive host files, or trying to break out of the container. If the attacker goes for the wall, Falco sees it.

## 10. MISP (Dharshan)

`[ON SCREEN: MISP enrichment beside an event, marked "context"]`

> MISP is our threat-intelligence library. When an attacker reaches for an IP address or a domain, PHANTOM asks MISP whether it's been seen before.
>
> That answer is shown as context, beside the evidence, never mixed into it. And nothing from our lab is shared outward unless the team decides to share it.

## 11. Arkime (Dharshan)

`[ON SCREEN: click "Open in Arkime" from a network event]`

> Finally, Arkime records the full packets. Alerts can be wrong; the packets let you check. From any network event in an investigation, one click opens the exact session in Arkime, found by the same Community ID. PHANTOM stores the link, not the packets, so the evidence store stays fast.

## 12. Raspberry Pi vs BeagleBone Black (Kishanth)

`[ON SCREEN: spec table, then the results table from the benchmark plan]`

> Can this run on cheap hardware? We deployed it on two boards.
>
> The Raspberry Pi 5 has four 64-bit cores at 2.4 gigahertz and [MEASURED: RAM of the board used] of memory. The BeagleBone Black has a single 32-bit core at 1 gigahertz and 512 megabytes.
>
> We replayed the same attack on both: the same SSH session and the same network traffic. We measured memory, CPU, how long an event takes to reach an investigation, dropped packets and power draw.
>
> On the Pi, [MEASURED: which components ran, peak memory, median event latency, power].
>
> On the BeagleBone, [MEASURED: which components ran, which could not, and why].
>
> So our recommended deployment is [CONCLUSION FROM THE RESULTS, for example "a BeagleBone as a cheap, disposable edge decoy reporting to a Pi hub"].

## 13. Closing (Kishanth)

`[ON SCREEN: the full investigation graph from the demo]`

> Here's what you just saw. An attacker walked into a company that doesn't exist. Two firewalls kept them inside. Ten tools watched from different angles. PHANTOM turned it all into one investigation, where every claim links to its evidence, predictions are labeled as predictions, and every change to the lab is verified and audited.
>
> Make the suspicious visible. Make the evidence connected. We're PHANTOM. Thank you.

---

## Benchmark plan

Run this before the pitch, then fill the results table and the `[MEASURED: …]` lines.

### Boards

| | Raspberry Pi 5 | BeagleBone Black |
|---|---|---|
| SoC | Broadcom BCM2712 | TI AM3358 (Sitara AM335x) |
| CPU | 4 × Arm Cortex-A76, 2.4 GHz, 64-bit | 1 × Arm Cortex-A8, 1 GHz, 32-bit (ARMv7) |
| RAM | Model-dependent: record yours | 512 MB DDR3 |
| Storage | microSD or NVMe (record yours) | 4 GB eMMC + microSD |

Check these against your boards' datasheets and record the exact models used.

### Method

1. Install the same OS release family on both boards and record kernel versions.
2. For each component, record whether an official build exists for the board's architecture (`arm64` vs `armhf`). A missing build is a result, not a failure of the test.
3. Use one fixed scenario on both boards: the same scripted SSH session against BlackSpider, plus the same packet capture replayed with `tcpreplay` at fixed rates.
4. Measure, with each set of components running:
   - idle and peak memory (`free -m`, `docker stats --no-stream`)
   - CPU (`pidstat 5`)
   - event latency: median and 95th percentile of `ingested_at - ts` from the `events` table
   - packet drops (Suricata `capture.kernel_drops`, Zeek `capture_loss.log`)
   - BlackSpider intent latency per command
   - power draw (inline USB power meter) and temperature (on the Pi, `vcgencmd measure_temp`)
5. Repeat each run three times and report the median.

Event latency query:

```sql
SELECT
  percentile_cont(0.5)  WITHIN GROUP (ORDER BY ingested_at - ts) AS p50,
  percentile_cont(0.95) WITHIN GROUP (ORDER BY ingested_at - ts) AS p95
FROM events
WHERE ingested_at BETWEEN :run_start AND :run_end;
```

### Results (fill in)

| Component | Pi 5: runs? | Pi 5: peak RAM | BBB: runs? | BBB: peak RAM | Notes |
|---|---|---|---|---|---|
| BlackSpider (honeypot + cleaner) | | | | | |
| BlackSpider intent model | | | | | latency per command |
| PHANTOM API + worker + PostgreSQL | | | | | |
| Suricata | | | | | drops at each replay rate |
| Zeek | | | | | `percent_lost` |
| Wazuh agent | | | | | |
| Wazuh manager | | | | | |
| osquery | | | | | |
| Falco | | | | | |
| Sysmon for Linux | | | | | |
| MISP | | | | | |
| Arkime + search backend | | | | | |
| **Event latency p50 / p95** | | | | | |
| **Power draw idle / under load** | | | | | |

### What we expect (hypotheses, not results)

These guide what to test first. Do not present them as findings.

- With 512 MB of RAM and a 32-bit CPU, the BeagleBone Black is unlikely to host the heavy services (Wazuh manager, MISP, Arkime with its search backend). Several tools may not publish 32-bit ARM builds at all; check each one.
- The BeagleBone is more plausible as an edge sensor (for example BlackSpider without the intent model, or a Wazuh agent) that reports to a bigger machine.
- The Pi 5 is more likely to run the core pipeline. MISP and Arkime may still need a separate machine, depending on the board's RAM.
