# PHANTOM — Real-World Incident-Based Pitch Script

**Duration:** Approximately 7 minutes  
**Speakers:** Kishanth, Dharshan, Amirtha and Kesivarshni  
**Project:** PHANTOM — Adaptive Cyber-Deception & Behavioral Intelligence  
**Tagline:** Make the suspicious visible. Make the evidence connected.

---

## 1. Introduction — Kishanth (0:00–0:45)

**[ON SCREEN: PHANTOM title. Transition to a timeline of a real cyber incident, then show the PHANTOM architecture.]**

In May 2021, one of the most important fuel pipeline operators in the United States was hit by a ransomware attack.

The Colonial Pipeline incident began with compromised VPN credentials. The company shut down pipeline operations while assessing the incident and protecting its systems.

Now consider the defender's problem.

An attacker may enter through one account, execute commands on a server, communicate across the network, access other systems and leave evidence in multiple places.

A firewall sees connections. An endpoint tool sees processes. A network sensor sees traffic. A deception system sees interactions with decoys.

But how do we connect all those observations into one investigation?

That is why we built **PHANTOM**.

PHANTOM creates a synthetic enterprise for attackers to interact with. It collects observations from deception, network and host sensors, connects supported evidence into investigations and safely adapts its controlled environment.

We are not claiming to prevent every cyberattack. We are demonstrating how to make suspicious activity observable, connected and explainable.

I'm Kishanth, and with me are Dharshan, Amirtha and Kesivarshni.

Let's see how it works.

---

## 2. Firewalls and Network Isolation — Dharshan (0:45–1:20)

**[ON SCREEN: Show the isolated PHANTOM lab, firewall rules, egress test and blocked connection evidence.]**

Let's return to Colonial Pipeline.

The attackers gained access through a legacy VPN account using compromised credentials. The incident demonstrated why access boundaries and containment matter in critical infrastructure.

PHANTOM approaches this problem from the perspective of deception.

Our honeypot is intentionally exposed to suspicious interactions. It can execute commands inside its controlled environment, so we cannot treat it like an ordinary application server.

We isolate the lab, restrict inbound access, and control outbound traffic using firewall rules.

We also account for a common container security mistake: published Docker ports can bypass firewall rules that administrators assume are protecting them.

So we test the actual network path from another machine rather than trusting the configuration alone.

When a connection is blocked, PHANTOM can preserve that observation as evidence.

The objective is simple: let us observe the attacker without allowing our deception environment to become infrastructure for another attack.

---

## 3. BlackSpider — Kishanth (1:20–2:05)

**[ON SCREEN: Show a controlled SSH interaction, BlackSpider session capture, command observations and the PHANTOM timeline.]**

In real-world SSH attacks, authentication is often only the beginning.

The SANS Internet Storm Center regularly documents SSH scanning and honeypot activity. Its reports include attackers attempting reconnaissance, credential manipulation and persistence through SSH keys.

These are exactly the kinds of behaviors a deception environment should capture.

This is BlackSpider, our Rust-based SSH honeypot.

When an interaction occurs, BlackSpider records session activity and commands. It also collects system-call observations from the controlled environment.

Its detection logic identifies supported behavior and maps it to MITRE ATT&CK.

We also use machine learning to estimate possible next behavior.

But there is an important distinction: a recorded command is an observation. A detection is an assessment based on evidence. A prediction is only a possibility.

PHANTOM preserves those differences instead of presenting every model output as a confirmed attack.

BlackSpider gives us the behavioral evidence. PHANTOM connects it to the wider investigation.

---

## 4. Wazuh — Dharshan (2:05–2:30)

**[ON SCREEN: Show a Wazuh event, monitored decoy-file change and the associated PHANTOM evidence.]**

In 2022, CISA investigated a real Log4Shell compromise involving an unpatched VMware Horizon server.

The investigation identified malicious PowerShell downloaders, malware delivery, scheduled-task persistence and internal network scanning.

That incident demonstrates why observing network traffic alone is not enough.

We also need to understand what is happening on the host.

Wazuh provides PHANTOM with host telemetry, including logs and file-integrity events.

For example, if someone modifies a monitored decoy file in our synthetic enterprise, Wazuh can report that change.

PHANTOM can then connect the host observation with related network and session evidence, where the supporting context exists.

We also disable independent automatic response in this design. Approved changes go through the PHANTOM controller so that every decision can be verified and audited.

---

## 5. Suricata — Dharshan (2:30–2:55)

**[ON SCREEN: Show a Suricata alert with source, destination, event type and Community ID.]**

In the Log4Shell investigation, CISA identified malicious downloads and communication with command-and-control infrastructure.

This is why network visibility matters.

Suricata is our network intrusion detection sensor. It inspects traffic against detection signatures and produces alerts for suspicious patterns.

We also use lab-specific rules to identify traffic involving our deception assets.

In a normal enterprise, an unusual connection might require further investigation. In our synthetic environment, interaction with a decoy is a valuable signal.

Suricata does not independently block traffic in our design. It produces evidence for investigation.

Where compatible identifiers are available, PHANTOM uses Community ID to associate its alert with the corresponding network connection record.

An alert tells us what deserves attention. The investigation tells us why.

---

## 6. Zeek — Amirtha (2:55–3:20)

**[ON SCREEN: Show a Zeek connection record and the matching Suricata alert connected in the investigation graph.]**

A network alert is useful, but an alert alone rarely explains the complete communication.

During the Log4Shell investigation, defenders needed to understand suspicious connections, malware downloads and internal scanning activity.

Zeek gives PHANTOM a different kind of network visibility.

Instead of focusing primarily on signature alerts, Zeek generates structured records about network activity, including connections, DNS requests and protocol metadata.

Suricata can tell us that a traffic pattern matched a detection rule.

Zeek can provide additional context about the connection.

We connect compatible records using Community ID where available.

This is important: matching connection records does not prove that two events belong to the same attacker. It establishes a relationship between network observations that can support an investigation.

That is how PHANTOM moves from isolated alerts toward connected evidence.

---

## 7. osquery — Kesivarshni (3:20–3:45)

**[ON SCREEN: Show an osquery result for listening services or firewall state, followed by a before-and-after verification.]**

In 2023, CISA and its partners published an advisory about Volt Typhoon, an actor targeting critical infrastructure.

One of the important techniques described was living off the land.

Instead of relying only on unfamiliar malware, attackers used legitimate administrative tools such as PowerShell, WMIC and other built-in utilities.

This creates a difficult problem for defenders: legitimate tools can also be used for malicious purposes.

PHANTOM uses osquery to inspect host state through SQL-based queries.

We can examine running processes, listening services, network connections and other system information.

We also use it for verification.

When PHANTOM's controller requests an approved change to the synthetic environment, osquery can check whether the expected configuration actually changed.

If verification fails, the action is recorded as failed or uncertain.

We do not report success just because an action was requested.

---

## 8. Sysmon — Amirtha (3:45–4:05)

**[ON SCREEN: Show a synthetic Windows host's process events and a process tree.]**

The SolarWinds compromise in 2020 demonstrated how a trusted software supply chain could become an entry point into multiple organizations.

After the compromised software was distributed, attackers used the access in some environments to conduct further activity.

Investigating this type of incident requires more than looking at network alerts. Defenders need to understand which processes ran, what they launched and what connections they made.

That is where Sysmon contributes to PHANTOM.

Sysmon provides detailed system telemetry, including process creation and network connection events on supported platforms.

Process identifiers and process GUIDs help analysts connect related activity over time.

In our synthetic enterprise, this allows us to build a more complete host activity timeline and relate it to other observations.

A process event is not automatically malicious. Its value comes from the surrounding evidence.

---

## 9. Falco — Kesivarshni (4:05–4:30)

**[ON SCREEN: Show a controlled Falco runtime alert and the associated evidence record.]**

In 2018, researchers at RedLock reported a cryptomining incident involving Tesla's cloud environment.

The investigation described an exposed Kubernetes administrative console and unauthorized use of cloud resources for cryptocurrency mining.

The incident illustrates a serious risk: a poorly secured cloud or container management environment can become an entry point for unauthorized activity.

PHANTOM uses Falco for runtime security visibility.

Falco monitors system activity and can generate alerts when configured rules identify suspicious behavior, including unexpected access to sensitive host paths or concerning container activity.

We tune our rules for the synthetic environment.

An attacker's shell activity inside a honeypot is expected. What matters is identifying behavior that threatens the host or crosses an intended isolation boundary.

Falco gives us another layer of visibility into the environment that contains our deception system.

---

## 10. MISP — Dharshan (4:30–4:55)

**[ON SCREEN: Show an event enriched with a MISP indicator match. Label it clearly as threat-intelligence context.]**

The SolarWinds compromise also demonstrated the importance of sharing and investigating indicators across organizations.

When a campaign affects multiple environments, defenders need ways to exchange information about suspicious domains, IP addresses, file hashes and other indicators.

MISP provides PHANTOM with a threat-intelligence enrichment layer.

When an event contains an indicator, PHANTOM can check whether it has been reported in available threat-intelligence sources.

But we keep this information separate from direct sensor evidence.

An IP address appearing in a threat-intelligence database does not prove that the current activity belongs to the same threat actor.

It is additional context that helps an analyst prioritize an investigation.

PHANTOM preserves that distinction and makes the intelligence source visible.

---

## 11. Arkime — Dharshan (4:55–5:20)

**[ON SCREEN: Select a PHANTOM network event and open its matching Arkime session.]**

During incident response, a network alert may identify suspicious activity, but analysts sometimes need to inspect the underlying communication.

That is the purpose of Arkime in our architecture.

Arkime captures and indexes network sessions so investigators can inspect the traffic associated with an event.

From a PHANTOM investigation, an analyst can open the corresponding Arkime session using a supported connection identifier.

Instead of copying large packet captures into our evidence database, PHANTOM stores a reference to the relevant session.

This allows the analyst to move from an alert, to its related evidence, and then to deeper network investigation.

We are connecting detection with forensic inspection.

---

## 12. Raspberry Pi 5 vs BeagleBone Black — Kishanth (5:20–6:25)

**[ON SCREEN: Show board specifications, deployment topology and actual benchmark results.]**

Security infrastructure is not always deployed inside a large data center.

Deception systems can also be useful at smaller locations, research labs and edge environments.

But hardware limitations matter.

We tested our PHANTOM deployment across two different platforms: the Raspberry Pi 5 and the BeagleBone Black.

The Raspberry Pi 5 has a quad-core 64-bit processor. The BeagleBone Black has a single-core 32-bit processor and 512 megabytes of RAM.

We ran the same controlled SSH scenario and replayed the same network traffic.

We measured memory usage, CPU consumption, event latency, packet loss and power consumption.

On the Raspberry Pi 5, **[MEASURED: components executed, peak memory, median and p95 event latency, power consumption].**

On the BeagleBone Black, **[MEASURED: components executed, components that could not run, and measured limitations].**

Based on those results, our recommended deployment is **[CONCLUSION BASED ON YOUR MEASUREMENTS].**

We do not assume that every security service belongs on every device.

We measure what can run at the edge and what should be handled by a more capable central system.

---

## 13. Closing — Kishanth (6:25–7:00)

**[ON SCREEN: Show the full PHANTOM investigation graph. Highlight original sensor events, evidence links, risk/confidence and the verified controller action.]**

Let's connect everything we have shown to the real world.

Colonial Pipeline demonstrated the operational consequences of compromised access.

Log4Shell demonstrated how exploitation can lead to malware delivery, persistence and internal reconnaissance.

Volt Typhoon demonstrated how attackers can use legitimate administrative tools to blend into normal activity.

SolarWinds demonstrated the complexity of investigating compromise across trusted software and connected environments.

And the Tesla incident demonstrated the risks of exposed cloud and container management infrastructure.

These incidents are different, but they expose a common investigation challenge: security evidence is distributed across systems, sensors and infrastructure.

PHANTOM brings those observations into one controlled environment.

It observes suspicious behavior through deception, connects supported evidence across sensors, separates facts from predictions, and verifies every approved change to its lab.

We are not trying to replace every security tool.

We are making the evidence from those tools more useful together.

**Make the suspicious visible. Make the evidence connected.**

We are PHANTOM. Thank you.

---

# Presenter Notes — Do Not Read Aloud

## Incident-to-tool mapping

| Section | Incident or reference | PHANTOM capability |
|---|---|---|
| Introduction | Colonial Pipeline, 2021 | Problem framing: compromised access and fragmented investigation evidence |
| Firewalls | Colonial Pipeline, 2021 | Isolation, egress control and lab safety |
| BlackSpider | SANS SSH honeypot reporting | SSH deception and behavioral observation |
| Wazuh | Log4Shell investigation, 2022 | Host logs and file-integrity telemetry |
| Suricata | Log4Shell investigation, 2022 | Signature-based network detection |
| Zeek | Log4Shell investigation, 2022 | Structured network context |
| osquery | Volt Typhoon advisory, 2023 | Host state and legitimate-tool context |
| Sysmon | SolarWinds, 2020 | Process and endpoint activity timeline |
| Falco | Tesla cryptomining incident, 2018 | Runtime and container visibility |
| MISP | SolarWinds, 2020 | Threat-intelligence enrichment |
| Arkime | Incident-response forensics | Network session inspection |
| Hardware | PHANTOM's own benchmark | Edge deployment feasibility |

## Technical accuracy checklist

Before presenting, verify these points:

1. **Firewalls:** Demonstrate the actual egress restriction and Docker-published-port filtering from a second machine.
2. **BlackSpider:** Verify whether syscall observations are linked to individual commands and sessions. If not, describe them as separate observations.
3. **Wazuh:** Show a real file-integrity or log event. A file change alone does not prove malicious activity.
4. **Suricata and Zeek:** Verify Community ID compatibility on the same captured connection.
5. **osquery:** Show a real query result and a real post-action verification.
6. **Sysmon:** Specify whether you use Windows Sysmon or Sysmon for Linux. Their telemetry differs.
7. **Falco:** Demonstrate the actual rule and event. Do not claim universal container-escape detection.
8. **MISP:** Show the indicator source and timestamp. Do not attribute an actor based on a single IOC.
9. **Arkime:** Demonstrate the actual PHANTOM-to-Arkime session lookup.
10. **Hardware:** Fill in measured results. Do not estimate performance.

## Claims that must not be made

- “PHANTOM would have prevented Colonial Pipeline.”
- “A Community ID proves two events came from the same attacker.”
- “Every command and syscall is perfectly correlated” unless verified.
- “An IOC match proves threat actor attribution.”
- “Falco detects every container escape.”
- “All components run on both boards” without measured proof.
- “The system is fully autonomous” if actions are predefined and allowlisted.

## Delivery guidance

- Do not read the incident descriptions as a history lesson. Use each incident to establish the problem, then immediately demonstrate the corresponding PHANTOM capability.
- Keep the dashboard visible while explaining the evidence.
- Avoid spending too long on tool definitions.
- If an integration is not working, remove its live-demo claim and describe it as planned work.
- Never present replayed or seeded events as live attacker activity.
