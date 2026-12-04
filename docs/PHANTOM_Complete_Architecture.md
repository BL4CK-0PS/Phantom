# PHANTOM — Complete System Architecture

**Version:** 2.1  
**Date:** 04 December 2026  
**Changes in 2.1:** Added UFW (host firewall), Suricata (network IDS), Wazuh (host monitoring), Sysmon (process and network telemetry), Falco (container runtime detection), MISP (threat-intelligence enrichment) and Arkime (full packet capture) alongside Zeek and osquery. Added sensor roles and priorities (Section 5.2), firewall design (Section 11.4) and team ownership and task split (Section 21).  
**Project:** Clash of Commits — PS-CYB-03, Living Hacker Trap  
**Positioning:** Adaptive Cyber-Deception & Behavioral Intelligence

> **Tagline:** Make the suspicious visible. Make the evidence connected.

---

## 1. Executive Summary

PHANTOM is an adaptive cyber-deception and evidence-correlation platform. It maintains a controlled synthetic enterprise environment containing fictional assets, identities, services, credentials, documents and deception assets (decoys).

It collects observations from deception, network and host sensors; normalizes and preserves those observations; correlates related evidence into investigations; and presents explainable timelines, relationships, risk assessments and confidence levels. A bounded policy controller can adjust predefined parts of the synthetic environment in response to supported evidence.

PHANTOM is **not** intended to replace a SIEM, become a generic SOC dashboard, or act as an unrestricted autonomous security agent. Its differentiator is the connected workflow between deception activity, evidence-backed investigation and safe adaptation of the deception environment.

### 1.1 Core product statement

PHANTOM observes suspicious behavior through deception, connects evidence across sensors, builds explainable investigations and adapts its controlled environment through safe, predefined policies.

### 1.2 Design principles

1. Evidence before conclusions.
2. Preserve raw observations and provenance.
3. Separate observed facts, correlations, inferences and predictions.
4. Keep risk and confidence as separate values.
5. Make automated actions bounded, verifiable and auditable.
6. Keep the LLM outside the execution and policy-enforcement path.
7. Isolate the synthetic environment from real networks and systems.
8. Prefer a modular monolith over premature microservices.
9. Make every important investigation claim traceable to supporting evidence.

---

## 2. Goals and Non-Goals

### 2.1 Goals

- Provide a controlled synthetic enterprise for cyber-deception.
- Integrate BlackSpider as the primary behavioral deception sensor.
- Add network context through Suricata (signature alerts) and Zeek (protocol metadata), with full packet capture in Arkime.
- Add host context through Wazuh, osquery, Sysmon and Falco, each with a distinct role (Section 5.2).
- Enrich indicators with MISP threat intelligence, labeled as context rather than evidence.
- Enforce deny-by-default host firewall policy with UFW and ingest firewall block logs as evidence.
- Normalize events into a versioned common schema.
- Preserve raw-event references, timestamps and sensor provenance.
- Correlate observations into explainable investigations.
- Represent investigations as timelines and typed evidence graphs.
- Calculate transparent risk and confidence assessments.
- Execute only allowlisted, lab-scoped deception actions.
- Verify and audit every controller action.
- Provide an analyst interface for investigation and environment monitoring.

### 2.2 Non-goals

- Replacing enterprise SIEM, EDR, NDR or SOAR products.
- Performing unrestricted remediation on real infrastructure.
- Allowing an LLM to execute shell commands or change policies.
- Treating model predictions as confirmed attacker behavior.
- Integrating every available security tool merely to increase sensor count.
- Building a distributed microservice platform for the initial hackathon release.

---

## 3. System Context

### 3.1 Main actors

| Actor | Responsibility |
|---|---|
| Analyst | Reviews investigations, evidence, risk and recommended next steps |
| Administrator | Configures sensors, synthetic assets, policies and access |
| Sensor | Produces observations from the deception or lab environment |
| Ingestion worker | Validates, normalizes, deduplicates and persists events |
| Correlation engine | Links observations using explicit evidence and context |
| Policy controller | Evaluates approved rules and performs bounded lab actions |
| Intelligence assistant | Explains evidence and drafts reports without executing actions |

### 3.2 System boundary

PHANTOM has three primary trust zones:

- **Isolated lab:** synthetic hosts, decoys and sensor agents.
- **PHANTOM management:** API, workers, database, correlation and policy services.
- **Analyst zone:** browser-based dashboard and administrative interface.

Telemetry crosses from the lab into the management zone through a controlled ingestion path. Management access to the lab is restricted to explicitly approved operations. The database is not exposed publicly.

---

## 4. High-Level Architecture

```mermaid
flowchart TB
    subgraph LAB["ISOLATED SYNTHETIC ENTERPRISE"]
        ENV["Synthetic assets, identities and decoys"]
        FW["UFW + BlackSpider egress firewall"]
        BS["BlackSpider (deception)"]
        NET["Suricata / Zeek / Arkime (network)"]
        HOST["Wazuh / osquery / Sysmon / Falco (host)"]
        ENV --- FW
        ENV --> BS
        ENV --> NET
        ENV --> HOST
        FW -->|"block logs"| HOST
    end

    MISP["MISP (enrichment only)"]

    subgraph ING["INGESTION AND EVIDENCE"]
        AD["Sensor adapters"]
        VAL["Parse, validate and normalize"]
        DED["Deduplicate and preserve provenance"]
        DB[("PostgreSQL evidence store")]
        AD --> VAL --> DED --> DB
    end

    subgraph INT["INVESTIGATION INTELLIGENCE"]
        COR["Context and correlation"]
        GRAPH["Investigation graph"]
        RISK["Risk and confidence engine"]
        COR --> GRAPH --> RISK
    end

    subgraph CTRL["BOUNDED CONTROL"]
        POLICY["Policy evaluation and safety guard"]
        ACTION["Allowlisted deception action"]
        VERIFY["Action verification and audit"]
        POLICY --> ACTION --> VERIFY
    end

    API["Axum API and WebSocket"]
    UI["React analyst dashboard"]
    LLM["Optional evidence-grounded LLM"]

    BS --> AD
    NET --> AD
    HOST --> AD
    MISP -.->|"indicator lookups"| COR
    DB --> COR
    RISK --> POLICY
    DB --> API
    COR --> API
    RISK --> API
    VERIFY --> DB
    API <--> UI
    DB --> LLM
    LLM --> API

    style LAB fill:#eef4ff,stroke:#5577aa
    style ING fill:#edf8f0,stroke:#4d8b61
    style INT fill:#fff6e8,stroke:#b58a42
    style CTRL fill:#fff0f0,stroke:#aa5555
```

The optional LLM receives a bounded evidence package. It has no direct connection to the controller and cannot execute actions.

MISP is drawn with a dashed line because it supplies enrichment, not observations. A MISP match says "this indicator is known elsewhere"; it never says "this happened in the lab". Arkime holds the packet-level record; PHANTOM stores a link to the Arkime session, not the packets.

---

## 5. Core Components

### 5.1 Synthetic Enterprise / Deception Environment Engine

Maintains the fictional organization and its controlled environment.

**Entities:**
- Organizations and departments.
- Synthetic users and identities.
- Hosts, servers and network assets.
- Services and exposed interfaces.
- Fake credentials and documents.
- Decoy shares, directories and endpoints.
- Relationships between assets and identities.

**Responsibilities:**
- Create and maintain synthetic assets.
- Assign stable identifiers.
- Define approved relationships.
- Track decoy state and profile.
- Expose a controlled configuration interface to the policy controller.
- Support deterministic environment reset for testing and demonstrations.

The environment model must be explicit. Do not infer asset ownership or identity from an IP address alone.

### 5.2 Sensor Integration Engine

Uses adapters to isolate PHANTOM from sensor-specific formats.

| Sensor | Layer | Primary role | Priority | Owner |
|---|---|---|---:|---|
| BlackSpider | Deception | SSH decoy: auth, command lifecycle, syscall traces, outbound attempts, detections | P0 | Kishanth |
| UFW | Enforcement + log | Host firewall; `[UFW BLOCK]` logs are evidence of denied traffic | P0 | Dharshan |
| Suricata | Network | Signature-based IDS alerts and EVE JSON protocol records | P1 | Dharshan |
| Zeek | Network | Protocol metadata (`conn`, `dns`, `http`, `ssl`, `ssh` logs) | P1 | Amirtha |
| Wazuh | Host | Log analysis, file-integrity monitoring and rule alerts; collects kernel firewall logs | P1 | Dharshan |
| osquery | Host | Scheduled host-state snapshots and post-action verification queries | P2 | Kesivarshni |
| Falco | Host (containers) | Runtime rules for lab containers: unexpected shells, sensitive file access, escape indicators | P2 | Kesivarshni |
| Sysmon | Host | Process-creation and network-connection events with process GUIDs on non-honeypot lab hosts | P2 | Amirtha |
| MISP | Enrichment | Threat-intelligence lookups for IPs, domains and hashes; never a source of observations | P2 | Dharshan |
| Arkime | Network (PCAP) | Full packet capture and session index; PHANTOM stores links, not packets | P3 | Dharshan |

**BlackSpider** is the primary behavioral deception sensor. PHANTOM should add cross-sensor context and evidence correlation rather than duplicate BlackSpider's internal classifier.

#### 5.2.1 Why each sensor is here

Ten sources is a lot for a hackathon. Each one earns its place only through a role no other source covers. If a sensor's role cannot be shown in the demo scenario (Section 16), drop it rather than ship it half-integrated.

- **Suricata vs Zeek.** Suricata answers "did traffic match a known-bad signature?"; Zeek answers "what protocol conversation happened?". Both emit [Community ID](https://github.com/corelight/community-id-spec) flow hashes, which is the correlation key between them and Arkime.
- **Wazuh vs osquery.** Wazuh reacts to logs and file changes as they happen. osquery answers questions about current state on demand, so it doubles as the controller's verification tool ("is the decoy service now listening?").
- **Sysmon vs Falco vs BlackSpider.** BlackSpider already traces every command inside its honeypot with `strace`. Sysmon covers other synthetic hosts at the process level. Falco covers the container boundary itself, which neither of the others sees.
- **Arkime.** It is the only source that preserves packet payloads, so an analyst can check a disputed alert against the raw traffic. It needs its own OpenSearch or Elasticsearch backend, so it is the heaviest component and is P3.
- **MISP.** It is context only. A MISP hit raises nothing on its own; it is shown beside the evidence it enriches, with the MISP event ID and the time of the lookup.

#### 5.2.2 Integration rules for all sensors

- **One ingestion path per record.** Each raw record enters PHANTOM through exactly one adapter. Wazuh can also read Suricata and Sysmon output, but PHANTOM ingests those through their own adapters, and Wazuh must not forward them. This avoids duplicate evidence inflating risk (Section 5.6).
- **Detection only, no automatic response.** Wazuh active response is disabled, Suricata runs in IDS mode (not inline IPS), and Falco has no response actions configured. The PHANTOM controller (Section 5.7) is the only component allowed to change the lab. A sensor that blocks attackers on its own would end the deception and bypass the audit trail.
- **Capture privileges are explicit exceptions.** Suricata, Zeek and Arkime need packet capture on the lab bridge (`br-honeynet`), and Falco needs kernel event access. Grant only the specific capabilities each needs (for example `NET_RAW` and `NET_ADMIN` for capture), and record each exception in the deployment notes. Do not give them write access to the lab.
- **Sensor alerts are labeled as sensor claims.** A Suricata signature or Falco rule firing is observed. What the rule's name implies (for example "scan" or "privilege escalation") is the rule author's interpretation and is displayed as such.

Each adapter should:
- Parse the native sensor format.
- Validate required fields.
- Convert timestamps to UTC while preserving source time.
- Map native event types to canonical event types.
- Preserve the original payload or a durable raw-event reference.
- Attach sensor identity and adapter version.
- Reject or quarantine malformed records.
- Be independently testable with recorded fixtures.

**Important:** ML classifications and tactic predictions from a sensor are model outputs, not confirmed observations. PHANTOM must preserve that distinction.

### 5.3 Evidence Pipeline

The evidence pipeline is responsible for reliable ingestion.

Stages:

1. Receive raw sensor record.
2. Authenticate or validate the source where supported.
3. Parse the payload.
4. Validate schema and size limits.
5. Normalize timestamps and event fields.
6. Deduplicate using a stable source ID or deterministic fingerprint.
7. Persist the raw reference and normalized event.
8. Schedule downstream correlation.
9. Publish a lightweight update notification.

Malformed records should be quarantined with a reason. A worker restart must not silently lose already accepted events. Durable persistence should occur before correlation and policy evaluation.

### 5.4 Behavioral Context and Correlation Engine

Connects observations only when supported by explicit evidence or reliable context.

Potential correlation keys:
- Sensor session ID, and BlackSpider `command_id` for command-level links.
- Community ID flow hash, shared by Suricata, Zeek and Arkime records of the same flow.
- Stable synthetic asset ID.
- Explicit identity ID.
- Source and destination tuple combined with a time interval and supporting session context.
- Process or connection identifiers where available.
- Explicit relationships from the synthetic environment model.

Do not merge events simply because they share an IP address or occur close together in time.

A worked example of cross-sensor correlation: an attacker in the BlackSpider decoy runs `curl` to an external host. BlackSpider records the outbound `connect` in `network_attempts.jsonl` with `session_id` and `command_id`; the egress firewall drops the packet and logs it; Suricata and Zeek see the SYN on the lab bridge. PHANTOM links the BlackSpider record to the firewall and network records by destination address, port and a bounded time window. Because a denied connection may not expose a source port, this link uses a weaker method than Community ID and must carry lower confidence.

Correlation output should include:
- The linked event IDs.
- The correlation method.
- Supporting evidence.
- Time interval.
- Confidence.
- Any known limitations.

### 5.5 Investigation Graph

Represents an investigation as a typed graph.

**Node types:**
- Event
- Asset
- Identity
- Session
- Investigation
- Sensor
- Policy
- Action

**Relationship types:**

| Edge | Meaning |
|---|---|
| `OBSERVED_BY` | Event was recorded by a sensor |
| `INTERACTED_WITH` | Session interacted with an asset or decoy |
| `ASSOCIATED_WITH` | Explicitly supported association |
| `CORRELATED_WITH` | Events linked by a documented correlation method |
| `DERIVED_FROM` | Inference was derived from evidence |
| `PREDICTS` | Model output predicts a possible future or related behavior |
| `BELONGS_TO` | Entity belongs to an investigation or synthetic organization |
| `TRIGGERED_POLICY` | Evidence caused a policy evaluation |
| `ACTIONED_BY` | A policy execution performed an action |

Edges should preserve supporting evidence IDs, timestamps or intervals, correlation method and confidence where applicable.

### 5.6 Risk and Confidence Engine

Risk and confidence are different measurements.

- **Risk:** significance of the supported behavior under documented rules.
- **Confidence:** strength and completeness of the evidence supporting the assessment.
- **Prediction:** a model-generated possibility, not an observed fact.

Start with deterministic, explainable rules. Avoid an opaque model or LLM-generated risk score in the first release.

A conceptual scoring model is:

\[
R = \sum_{i=1}^{n} w_i e_i
\]

Where:
- \(R\) is the risk score.
- \(w_i\) is the documented weight of a rule.
- \(e_i\) is the rule's evidence value.

This is only a starting model. Define and validate the weights against repeatable scenarios before presenting the score as meaningful.

Safeguards:
- Do not double-count duplicate observations.
- Do not count correlated copies as independent evidence.
- Keep prediction scores separate from risk.
- Show the rules and evidence contributing to an assessment.
- Record score version and assessment timestamp.

### 5.7 Adaptive Deception Controller

The controller is a bounded policy engine, not an unrestricted autonomous agent.

**Possible predefined actions:**
- Activate an approved decoy.
- Switch to a predefined decoy profile.
- Increase monitoring within the synthetic lab.
- Add an approved synthetic asset or relationship.
- Trigger a simulated containment state.
- Apply a predefined firewall profile to a synthetic lab host (Section 11.4), verified afterwards by reading the active rules back and by an osquery check.
- Preserve investigation evidence.
- Reset the lab to a known baseline.

**Controller lifecycle:**

```mermaid
flowchart TD
    E["Evidence or investigation update"] --> C["Build policy context"]
    C --> M["Match predefined policy"]
    M --> G{"Safety validation passes?"}
    G -- No --> D["Reject and audit decision"]
    G -- Yes --> A["Execute allowlisted action"]
    A --> V{"Configuration verified?"}
    V -- Yes --> S["Record success and audit"]
    V -- No --> F["Record failed or uncertain outcome"]
```

**Required controls:**
- Typed allowlist of supported actions.
- Synthetic-target validation.
- Scope and resource limits.
- Idempotency key per execution.
- Policy execution ID.
- Cooldowns and maximum execution counts.
- Loop prevention.
- Audit record for every decision and action.
- Post-action verification.
- Explicit failure or uncertain status when verification fails.

The controller must not accept arbitrary shell commands or arbitrary target addresses. It must not perform remediation on real-world systems.

### 5.8 Intelligence Assistant

The optional LLM is an explanation and reporting layer.

**Allowed tasks:**
- Summarize an investigation.
- Explain why events were correlated.
- Explain a risk assessment using its source rules.
- Identify missing evidence.
- Suggest investigation questions.
- Draft evidence-grounded reports.
- Explain observed versus predicted behavior.

**Prohibited tasks:**
- Invent events or evidence IDs.
- Modify raw telemetry.
- Change policy definitions.
- Execute actions.
- Directly call infrastructure or shell tools.
- Convert predictions into confirmed activity.

Treat all sensor telemetry as untrusted input. Defend against prompt injection by keeping telemetry in clearly delimited data fields and by not granting the model tools that can modify the environment.

### 5.9 API and Real-Time Updates

The API provides authenticated access to system state. WebSocket messages should be notifications, not the only source of truth. Clients should retrieve authoritative state through REST and recover after reconnecting using a durable cursor or sequence.

### 5.10 Audit and Validation

Record:
- Who or what initiated a policy evaluation.
- Triggering evidence IDs.
- Policy ID and policy version.
- Safety validation results.
- Action parameters in a safe, structured form.
- Idempotency key.
- Execution result.
- Verification result.
- Timestamp and actor identity.

Audit records should be append-oriented and protected from ordinary analyst modification.

---

## 6. Event Model and Data Contracts

### 6.1 Canonical event example

```json
{
  "id": "evt_001",
  "schema_version": "1.0",
  "timestamp": "2026-12-04T04:00:00Z",
  "ingested_at": "2026-12-04T04:00:01Z",
  "source": {
    "sensor": "blackspider",
    "sensor_id": "bs-01"
  },
  "event_type": "command_observation",
  "asset_id": "asset_001",
  "session_id": "session_001",
  "evidence_type": "observed",
  "data": {
    "command": "whoami"
  },
  "provenance": {
    "raw_event_ref": "raw_001",
    "adapter_version": "1.0"
  }
}
```

This is an illustrative contract. Actual fields should be finalized against the real payloads of every integrated sensor. Version the schema from the beginning.

Network events add an optional `network` block (`src_ip`, `src_port`, `dst_ip`, `dst_port`, `proto`, `community_id`). Enrichment from MISP is stored separately from the event, in an `enrichments` record that references the event ID, so that enrichment never alters the observation.

### 6.2 Evidence semantics

| Type | Definition | Example |
|---|---|---|
| Observed | Directly recorded by a sensor | SSH session started |
| Correlated | Linked using explicit supporting context | Two events share a verified session ID |
| Inferred | Derived from one or more observations | Likely credential discovery behavior |
| Predicted | Model-generated possibility | Possible next tactic |

A predicted event must never be displayed as an observed event.

### 6.3 Raw and normalized data

Retain:
- Raw-event reference or immutable raw payload.
- Normalized event.
- Sensor identity.
- Source timestamp.
- Ingestion timestamp.
- Adapter version.
- Schema version.
- Validation status.
- Deduplication key.

Do not silently overwrite the original source record during normalization.

---

## 7. Data Storage Design

Use PostgreSQL for the initial implementation. A separate graph database is not necessary for the hackathon; graph relationships can be represented through relational tables and queried for the investigation view.

### 7.1 Proposed tables

| Table | Purpose |
|---|---|
| `organizations` | Synthetic organizations |
| `assets` | Hosts, services and decoys |
| `identities` | Synthetic users and credentials metadata |
| `asset_relationships` | Explicit synthetic relationships |
| `sensors` | Registered sensor instances |
| `sensor_health` | Sensor status and health history |
| `raw_events` | Raw payload or raw-event reference |
| `events` | Canonical normalized events |
| `sessions` | Sensor and synthetic interaction sessions |
| `investigations` | Investigation records |
| `investigation_events` | Events associated with investigations |
| `evidence_links` | Typed evidence relationships |
| `risk_assessments` | Versioned risk and confidence outputs |
| `policies` | Approved policy definitions |
| `policy_executions` | Policy decisions and execution state |
| `audit_records` | Administrative and controller audit trail |
| `enrichments` | MISP lookups: indicator, matched MISP event ID, lookup time; references the event, never modifies it |
| `pcap_refs` | Arkime session links keyed by Community ID and time range |
| `firewall_profiles` | Predefined, versioned UFW profiles the controller may apply |
| `firewall_state` | Last verified firewall profile per lab host, with verification time |

### 7.2 Data integrity requirements

- Use stable primary keys.
- Enforce foreign keys where relationships are known.
- Index timestamps, sensor IDs, session IDs, asset IDs and investigation IDs used in common queries.
- Store timestamps in UTC.
- Use transactions for related writes.
- Make deduplication explicit.
- Keep policy execution state durable.
- Avoid storing secrets or real credentials in the synthetic environment.

---

## 8. Backend Architecture

### 8.1 Recommended stack

| Layer | Technology |
|---|---|
| Backend | Rust |
| HTTP API | Axum |
| Async runtime | Tokio |
| Database | PostgreSQL |
| Database access | SQLx 0.9 (chosen; see §19 item 3) |
| Frontend | React + TypeScript |
| Styling | Tailwind CSS |
| Investigation graph | React Flow |
| Real-time updates | WebSockets |
| Deployment | Docker Compose |
| Optional intelligence | Local or API-hosted LLM |

SQLx was chosen over Diesel: async-native on Tokio, plain SQL migrations, and no ORM layer between the evidence rules and the queries. Do not add Diesel alongside it.

### 8.2 Runtime processes

Start with two backend processes:

- `phantom-api`: authentication, REST endpoints and WebSocket notifications.
- `phantom-worker`: ingestion, correlation, risk evaluation and policy processing.

PostgreSQL is the durable store. Sensors remain separate processes or containers.

### 8.3 Suggested repository layout

```text
phantom/
├── apps/
│   ├── phantom-api/
│   └── phantom-worker/
├── crates/
│   ├── phantom-domain/
│   ├── phantom-ingestion/
│   ├── phantom-correlation/
│   ├── phantom-risk/
│   ├── phantom-deception/
│   ├── phantom-controller/
│   ├── phantom-intelligence/
│   ├── phantom-storage/
│   ├── phantom-api-contracts/
│   └── phantom-observability/
├── frontend/
├── configs/
├── deployments/
├── migrations/
├── tests/
└── docs/
```

This is a target structure, not a requirement to create every crate on day one. Begin with fewer modules if that reduces integration overhead.

---

## 9. API Design

Use the `/api/v1` prefix.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/dashboard/overview` | Dashboard summary |
| GET | `/sensors` | List sensors |
| GET | `/sensors/{id}/health` | Sensor health |
| GET | `/events` | Search events |
| GET | `/events/{id}` | Event details |
| GET | `/assets` | List synthetic assets |
| GET | `/assets/{id}/relationships` | Asset relationships |
| GET | `/sessions` | List sessions |
| GET | `/investigations` | List investigations |
| GET | `/investigations/{id}` | Investigation details |
| GET | `/investigations/{id}/evidence` | Evidence list |
| GET | `/investigations/{id}/graph` | Investigation graph |
| GET | `/investigations/{id}/risk` | Risk assessment |
| GET/POST | `/policies` | List or create approved policies |
| GET | `/actions` | Action history |
| GET | `/environment` | Environment state |
| GET | `/environment/decoys` | Decoy inventory |
| GET | `/environment/firewall` | Active firewall profile and last verification per lab host |
| GET | `/events/{id}/enrichments` | MISP enrichment for an event |
| GET | `/events/{id}/pcap` | Arkime session link for a network event, if captured |
| GET | `/reports` | Reports |
| GET | `/audit` | Audit records |

Policy mutation endpoints must require appropriate authorization and should be unavailable to ordinary analyst roles.

### 9.1 WebSocket events

Suggested notification names:

- `event.ingested`
- `investigation.created`
- `investigation.updated`
- `evidence.linked`
- `risk.updated`
- `sensor.health_changed`
- `policy.triggered`
- `action.completed`
- `action.failed`

Notifications should include identifiers and sequence/cursor information. The frontend should fetch full records through the API.

---

## 10. Frontend Architecture

### 10.1 Main screens

1. **Operations dashboard**
   - Environment health.
   - Sensor health.
   - Active investigations.
   - Recent activity.
   - Policy activity.
   - Ingestion and processing status.

2. **Investigation workspace**
   - Event timeline.
   - Interactive evidence graph.
   - Evidence details and provenance, with sensor-specific detail views (BlackSpider command, Suricata alert, Zeek log, Falco rule, Sysmon process tree).
   - MISP enrichment shown beside the evidence, visibly marked as context.
   - "Open in Arkime" link for network events that have a captured session.
   - Risk and confidence explanation.
   - Intelligence summary.
   - Related assets and sessions.

3. **Deception environment**
   - Synthetic assets.
   - Decoy inventory.
   - Asset relationships.
   - Active decoy profiles.
   - Firewall profile per lab host and recent blocked connections.
   - Environment health.

4. **Adaptive controller**
   - Policy definitions.
   - Triggering evidence.
   - Policy evaluation result.
   - Action execution status.
   - Verification and audit history.

5. **Intelligence and reporting**
   - Evidence-grounded summaries.
   - Investigation reports.
   - ATT&CK context where supported.
   - Correlation quality and sensor health metrics.

The investigation workspace is the primary product surface. Avoid spending the majority of implementation time on decorative dashboards before the evidence workflow works.

### 10.2 Frontend state

Keep selected investigation and selected event state shared between the timeline, graph and evidence panel. Avoid maintaining separate, conflicting copies of the same investigation data.

---

## 11. Deployment Architecture and Network Security

### 11.1 Initial deployment

Use Docker Compose for the hackathon build.

Possible services:
- `phantom-api`
- `phantom-worker`
- `phantom-db`
- `blackspider` (honeypot + comm-agent, from the BlackSpider repository)
- `suricata`, `zeek` (capture on the lab bridge)
- `wazuh-manager` (manager only; PHANTOM is the analyst UI, so the Wazuh indexer and dashboard are not required)
- `osquery`, `falco`, `sysmon` (on lab hosts; P2)
- `misp` (P2; can run on a separate machine because of its size)
- `arkime` + its OpenSearch/Elasticsearch backend (P3; heaviest service, size the VM for it)
- `synthetic-enterprise`
- `attack-simulator` (test environment only)

UFW is not a container. It runs on the Linux host or VM that runs Docker (Section 11.4).

Treat memory as a real constraint: Arkime's search backend and MISP are the largest services. If the demo VM cannot run everything, bring services up by priority (P0 first) and leave P3 services out rather than starving the core pipeline.

### 11.2 Network segmentation

```mermaid
flowchart LR
    subgraph LAB["ISOLATED LAB"]
        HOSTS["Synthetic hosts"]
        DECOYS["Decoy services"]
        SENSORS["BlackSpider / Suricata / Zeek / Arkime<br/>Wazuh agent / osquery / Sysmon / Falco"]
        EGRESS["Egress firewall<br/>(DOCKER-USER, default deny)"]
        HOSTS --- DECOYS
        HOSTS --- SENSORS
        HOSTS --- EGRESS
    end

    UFW["UFW host perimeter<br/>(default deny inbound)"]
    MISPZ["MISP"]

    subgraph MGMT["PHANTOM MANAGEMENT"]
        INGEST["Controlled ingestion"]
        API["API"]
        WORKER["Worker"]
        DB[("PostgreSQL")]
        POLICY["Policy guard"]
        INGEST --> WORKER
        WORKER --> DB
        API --> DB
        WORKER --> POLICY
    end

    subgraph ANALYST["ANALYST ZONE"]
        BROWSER["Browser dashboard"]
    end

    SENSORS -->|"Restricted telemetry path"| INGEST
    BROWSER -->|"TLS / authenticated API"| UFW
    UFW --> API
    POLICY -->|"Allowlisted lab-only control"| DECOYS
    WORKER -.->|"enrichment lookups"| MISPZ
```

Network segmentation must be enforced with firewall and container policy. Separate Docker networks or logical labels alone are not sufficient security controls.

### 11.3 Security requirements

- No public database port.
- No unrestricted inbound access to the lab.
- Deny-by-default network policy.
- Restrict sensor and worker privileges.
- Use read-only filesystems where practical.
- Drop unnecessary Linux capabilities.
- Apply CPU, memory and process limits.
- Keep secrets outside source control.
- Authenticate sensor ingestion.
- Validate payload size and schema.
- Apply API authentication and role-based access control.
- Use parameterized database queries.
- Protect audit records.
- Restrict outbound network access.
- Do not expose real credentials or sensitive production data in synthetic assets.
- Never expose the Wazuh API, MISP, Arkime viewer or any OpenSearch/Elasticsearch port outside the analyst zone.
- Do not share lab observations to external MISP communities without an explicit team decision.

### 11.4 Host firewall: UFW

Two firewalls run on the lab host, each with a separate job. Keep them separate.

| Firewall | Scope | Authority for | Owner |
|---|---|---|---|
| BlackSpider `deploy/egress-firewall.sh` | iptables `DOCKER-USER` and `INPUT` hooks on `br-honeynet` (`172.30.99.0/24`) | Default-deny **egress** from the decoy. The honeypot runs attacker commands for real, so this must be in place before any interaction. | Kishanth |
| UFW | The host's own inbound and outbound traffic | Default-deny **perimeter**: who can reach SSH management, the decoy port, the dashboard and management services | Dharshan |

**Docker bypasses UFW.** When a container port is published, Docker writes its own NAT and `FORWARD` rules, and that traffic never reaches UFW's `INPUT` rules. A `ufw deny` therefore does not protect a published container port. To deal with this:

- Bind every published port to a specific address (`127.0.0.1:` or the analyst-zone interface), never to all interfaces by default. BlackSpider already binds its decoy to `127.0.0.1:2222` by default.
- Filter container traffic in the `DOCKER-USER` chain, as BlackSpider's egress script does.
- Prove the rules work by connecting from another machine; do not rely on reading `ufw status` (Section 19, item 8).

**Baseline UFW policy (target).** The ports below are the products' usual defaults; confirm each against the deployed configuration.

| Rule | Purpose |
|---|---|
| Allow management SSH (`22/tcp`) **from the admin address only**, added *before* `ufw enable` | Avoid locking the team out of the VM |
| `default deny incoming`, `default deny routed` | Deny-by-default perimeter |
| Allow the decoy SSH port only from the attack-simulator or demo network | Expose the trap, nothing else |
| Allow the dashboard/API (HTTPS) only from the analyst zone | Analyst access |
| Allow Wazuh agent ports (`1514/tcp`, `1515/tcp`) only from lab host addresses | Agent telemetry and enrollment |
| Allow MISP and the Arkime viewer only from the analyst zone | Restricted management UIs |
| No rule for PostgreSQL, the Wazuh API or OpenSearch/Elasticsearch | Never reachable from outside the host |
| Outbound: allow only DNS, package mirrors, Suricata rule updates and MISP feeds; deny the rest once setup is done | Limit what a compromised host can reach |
| `ufw logging low` (raise to `medium` while debugging) | Emit `[UFW BLOCK]` kernel log lines as evidence |

**Coexistence check.** After every `ufw enable`, `ufw reload` and reboot, run BlackSpider's `egress-firewall.sh status` and confirm its chains are still hooked. Rule order after a restart depends on which service loads first.

**Firewall logs as evidence.** Both firewalls write kernel log lines: UFW with the `[UFW BLOCK]` prefix, BlackSpider with `BLACKSPIDER_EGRESS_DROP:`. The Wazuh agent on the lab host collects the kernel log, and the Wazuh adapter normalizes these lines into `firewall_block` events (Section 5.2.2, one ingestion path). Confirm that the deployed Wazuh ruleset decodes both prefixes, and add a custom decoder if it does not.

**Firewall profiles for the controller.** The controller's "apply firewall profile" action (Section 5.7) only chooses among predefined, versioned profiles stored in `firewall_profiles`. Examples: `baseline`, `isolate-host` (block a lab host from all other lab hosts except sensor telemetry) and `expose-decoy` (open one additional decoy port).

- The action is typed: `ApplyFirewallProfile { host_id, profile_id, profile_version }`. The executor runs a fixed program with validated arguments. Nothing from telemetry is ever placed into a command string.
- On VM-based lab hosts the profile is applied with UFW. On container-based lab hosts it is rendered as `DOCKER-USER` rules, because UFW does not filter container traffic by default.
- Verification reads the active rules back and also queries osquery's `iptables` table. A mismatch records the action as `failed` or `uncertain` (Section 5.7), never as `success`.
- `isolate-host` must never block the sensor telemetry path. A contained host that goes silent hides evidence.

---

## 12. Reliability and Observability

### 12.1 Reliability requirements

- Persist accepted events before downstream processing.
- Make worker jobs retryable.
- Make processing idempotent.
- Quarantine malformed input.
- Track processing failures.
- Recover pending work after worker restart.
- Avoid duplicate policy execution.
- Verify controller actions after execution.
- Provide sensor health and last-seen timestamps.

A PostgreSQL-backed job table or transactional outbox is sufficient initially. Do not add Kafka or another message broker until measured throughput or operational requirements justify it.

### 12.2 Operational metrics

- Event ingestion rate.
- Event ingestion latency.
- Event-to-investigation latency.
- Processing backlog and age.
- Sensor last-seen time.
- Invalid and quarantined event count.
- Duplicate event count.
- Correlation outcomes.
- Policy evaluation latency.
- Action success, failure and uncertain counts.
- Verification failures.
- Capture drop counts for Suricata, Zeek and Arkime (dropped packets mean missing evidence).
- Wazuh agent connection state per lab host.
- Firewall block counts by prefix (`[UFW BLOCK]`, `BLACKSPIDER_EGRESS_DROP`).
- MISP lookup latency and hit rate.

Do not claim performance or detection improvements until they have been measured using repeatable tests.

---

## 13. Security and Threat Model

### 13.1 Key threats

| Threat | Risk | Mitigation |
|---|---|---|
| Malicious sensor payload | Parser compromise or corrupted evidence | Strict schema validation, size limits, isolation |
| Forged sensor identity | False attribution | Authenticated ingestion and sensor registration |
| Duplicate telemetry | Inflated risk or repeated actions | Stable deduplication and idempotency |
| False correlation | Incorrect investigation narrative | Explicit correlation rules and evidence links |
| Prompt injection in telemetry | LLM manipulation | Treat telemetry as untrusted data; no privileged tools |
| Controller abuse | Unsafe infrastructure changes | Typed allowlist, lab-only scope and audit |
| Policy loop | Repeated or cascading actions | Cooldowns, execution limits and loop prevention |
| Credential exposure | Unauthorized access | Synthetic-only credentials and secret management |
| Network escape | Lab compromise reaches other systems | Segmentation, egress restrictions and least privilege |
| Analyst privilege abuse | Unauthorized policy changes | RBAC and immutable audit trail |
| Docker publishes ports past UFW | Management services exposed despite `ufw deny` | Bind published ports to specific addresses, filter in `DOCKER-USER`, test from another machine |
| Sensor auto-response | Wazuh active response, Suricata IPS or Falco actions block the attacker, ending the deception outside the audit trail | Disable all sensor responses; only the PHANTOM controller acts |
| Duplicate ingestion through Wazuh | Suricata or Sysmon events counted twice, inflating risk | One ingestion path per record; Wazuh does not forward them |
| UFW lockout | Team loses access to the lab VM during setup | Allow admin SSH before `ufw enable`; keep console access |
| `isolate-host` blocks telemetry | Contained host goes silent and evidence is lost | Profiles always keep the sensor telemetry path open; tested |
| MISP feed treated as evidence | External intel inflates risk for lab activity | Enrichment stored separately and excluded from risk evidence counts unless a documented rule uses it |
| Lab data shared externally | Lab observations leak through MISP sync | No external MISP sharing without an explicit team decision |

### 13.2 BlackSpider integration considerations

The following points were identified in a user-provided technical review and should be verified against the current repository before implementation decisions are finalized:

- Syscall traces may not be directly correlated to individual commands or sessions.
- Session cleanup may lose session-end events or in-memory history.
- Base64 handling may transform short commands incorrectly.
- Model assets may be required at runtime.
- An intent-worker failure may affect combined worker behavior.
- Predictions must not be treated as confirmed activity.
- Sensor telemetry may be altered or truncated.

PHANTOM should preserve these limitations as sensor-quality metadata rather than silently treating all sensor output as equally reliable.

---

## 14. Testing and Validation

### 14.1 Test layers

1. **Unit tests:** schema validation, normalization, deduplication, risk rules and policy matching.
2. **Adapter tests:** recorded fixtures for every adapter: BlackSpider, Suricata EVE, Zeek logs, Wazuh alerts (including `[UFW BLOCK]` and `BLACKSPIDER_EGRESS_DROP` lines), osquery results, Falco events, Sysmon events and MISP responses.
3. **Contract tests:** canonical event schema and API response stability.
4. **Integration tests:** database persistence and worker recovery.
5. **Correlation tests:** known scenarios with expected event relationships.
6. **Policy tests:** allowlist, target validation, cooldown and idempotency.
7. **Security tests:** authentication, authorization, malformed payloads and isolation.
8. **End-to-end tests:** controlled scenario from sensor observation to investigation display.

### 14.2 Required negative tests

- Unrelated sessions must not be merged.
- Shared IP alone must not establish identity.
- Duplicate events must not inflate risk.
- Predictions must not appear as observed events.
- An action must not target a non-synthetic asset.
- An unauthorized analyst must not modify policies.
- A policy must not execute indefinitely.
- The LLM must not create nonexistent evidence references.
- A failed action must not be reported as successful.
- A malformed event must not crash the ingestion worker.
- A Suricata or Sysmon event seen by both its own adapter and Wazuh must be stored once.
- A MISP match must not appear as an observed event.
- From outside the analyst zone, PostgreSQL, the Wazuh API, MISP, the Arkime viewer and OpenSearch must be unreachable, tested by real connection attempts.
- From the decoy, outbound connections to the internet, the LAN and the host gateway must fail and must be logged.
- After `ufw reload` and after a reboot, BlackSpider's egress chains must still be active.
- `isolate-host` must not stop sensor telemetry from the isolated host.

### 14.3 Definition of done for the core demonstration

A controlled interaction with the BlackSpider deception service produces a real event; PHANTOM validates and persists it; the event appears in an investigation timeline with source provenance; and the analyst can inspect the underlying evidence.

This is the minimum credible proof that PHANTOM works.

---

## 15. Implementation Roadmap

### P0 — Working evidence pipeline

- Create backend and database. *(Kishanth)*
- Implement canonical event schema. *(Kishanth; reviewed by Dharshan and Amirtha)*
- Build BlackSpider adapter. *(Kishanth)*
- Apply BlackSpider egress firewall and UFW baseline; pass the isolation tests. *(Kishanth: egress; Dharshan: UFW)*
- Persist real sensor events. *(Kishanth)*
- Create investigation records. *(Kishanth)*
- Build basic timeline dashboard. *(Amirtha: implementation; Kesivarshni: design)*
- Display provenance and sensor health. *(Amirtha, Kesivarshni)*

**Exit condition:** A real BlackSpider event is visible in a PHANTOM investigation, and the decoy cannot reach the internet or the management services.

### P1 — Explainable investigations

- Add session and synthetic asset correlation. *(Kishanth)*
- Add evidence links. *(Kishanth)*
- Build investigation graph. *(Amirtha; Kesivarshni: node and edge visual language)*
- Add deterministic risk and confidence. *(Kishanth)*
- Add correlation tests. *(Kishanth)*
- Integrate Suricata and Wazuh, including firewall-log ingestion. *(Dharshan)*
- Integrate Zeek with Community ID enabled. *(Amirtha)*

**Exit condition:** A repeatable scenario creates explainable, evidence-backed links.

### P2 — Multi-sensor context and bounded adaptation

- Add cross-sensor correlation (Community ID, BlackSpider `command_id`, firewall logs). *(Kishanth, with each sensor owner supplying fixtures)*
- Implement allowlisted controller actions, including `ApplyFirewallProfile`. *(Kishanth: controller core; Dharshan: firewall profiles and executor)*
- Add verification, idempotency and audit. *(Kishanth; Kesivarshni: osquery verification queries)*
- Integrate osquery and Falco. *(Kesivarshni)*
- Integrate Sysmon on non-honeypot lab hosts. *(Amirtha)*
- Integrate MISP enrichment. *(Dharshan)*

**Exit condition:** A supported evidence pattern triggers a safe lab-only action, and PHANTOM verifies and records the outcome.

### P3 — Intelligence and polish

- Add Arkime packet capture and "Open in Arkime" links. *(Dharshan; Amirtha: link in the evidence panel)*
- Add evidence-grounded LLM summaries. *(Unassigned; decide after P2)*
- Add ATT&CK context where supported. *(Kishanth: BlackSpider mappings; Dharshan: Suricata and Wazuh rule metadata)*
- Add reports and export. *(Amirtha, Kesivarshni)*
- Improve metrics and interface. *(Kesivarshni, Amirtha)*
- Run end-to-end and isolation tests. *(All; Dharshan leads isolation tests)*

**Exit condition:** An analyst can investigate, explain and report a scenario without relying on unsupported claims.

---

## 16. Demo Scenario

Use a deterministic, isolated scenario:

1. Start the synthetic enterprise and PHANTOM services.
2. Confirm BlackSpider is healthy.
3. Generate a controlled interaction with a decoy SSH service.
4. Observe the session and command events.
5. The attacker tries an outbound download; show the BlackSpider network attempt, the firewall block and the Suricata/Zeek records linked in one investigation.
6. Ingest and persist the events.
7. Create or update an investigation.
8. Show the timeline and raw-event provenance.
9. Show only correlations supported by session, flow (Community ID) or asset context, each with its method and confidence.
10. Show MISP enrichment for the destination, marked as context.
11. Display the risk rules and confidence separately.
12. Trigger one predefined, lab-only deception policy (for example `isolate-host` or `expose-decoy`).
13. Verify the change by reading the rules back and with osquery; show that sensor telemetry kept flowing.
14. Show the policy execution and audit record.
15. Optionally open the flow in Arkime, and generate an evidence-grounded investigation summary.

Do not present simulated events as live sensor output. Label seeded or replayed data clearly.

---

## 17. Success Metrics

Measure the system using repeatable scenarios.

| Metric | What it measures |
|---|---|
| Ingestion latency | Time from source event to durable PHANTOM event |
| Investigation latency | Time from event ingestion to investigation update |
| Evidence traceability | Share of investigation claims linked to source evidence |
| Correlation correctness | Correct links compared with scenario ground truth |
| False correlation rate | Incorrect links created by the correlation engine |
| Policy verification rate | Actions whose resulting state was verified |
| Recovery behavior | Ability to resume processing after worker restart |
| Sensor availability | Sensor health and last-seen behavior |

Do not optimize for raw decoy interaction count alone. Measure evidence quality, investigation usefulness, response safety and operational reliability.

---

## 18. Key Architectural Decisions

| Decision | Recommendation | Reason |
|---|---|---|
| Architecture style | Modular monolith | Lower integration and deployment complexity |
| Backend | Rust + Axum | Strong typing and suitable async runtime |
| Database | PostgreSQL | Durable relational model and sufficient graph representation for MVP |
| Queue | PostgreSQL-backed jobs/outbox initially | Avoid premature infrastructure |
| Primary sensor | BlackSpider | Core behavioral deception capability |
| Network sensors | Suricata + Zeek, Arkime later | Alerts, protocol metadata and packets, joined by Community ID |
| Host sensors | Wazuh, osquery, Sysmon, Falco | Each covers a distinct role (Section 5.2.1) |
| Threat intelligence | MISP, enrichment only | Context without contaminating evidence |
| Host firewall | UFW for the perimeter, BlackSpider script for decoy egress | UFW does not filter Docker container traffic by default |
| Sensor responses | All disabled | The controller is the only component that changes the lab |
| Risk engine | Deterministic rules | Explainability and testability |
| Graph storage | Relational evidence links | Avoid premature graph database |
| LLM | Optional, evidence-grounded | Useful explanation layer without execution authority |
| Deployment | Docker Compose | Fast local and demo deployment |
| Frontend graph | React Flow | Interactive investigation relationships |

---

## 19. Open Decisions and Assumptions

These items must be verified or decided during implementation:

1. Inspect the current BlackSpider repository and confirm actual event formats and runtime behavior.
2. Confirm BlackSpider license and attribution requirements.
3. ~~Decide whether SQLx or Diesel will be used.~~ **Decided:** SQLx 0.9, static SQL with bind parameters only (`crates/phantom-storage`).
4. Define the canonical schema against real sensor payloads.
5. Define the synthetic enterprise scenario and its ground truth.
6. Define risk rules and weights using repeatable tests.
7. Define the exact allowlisted controller actions.
8. Validate network isolation with actual connectivity tests.
9. Confirm each sensor's role appears in the demo scenario; drop any that does not (Section 5.2.1).
10. Decide whether an LLM is necessary after the evidence workflow works.
11. Decide which adapter ingests `BLACKSPIDER_EGRESS_DROP` lines. BlackSpider can read them through `BLACKSPIDER_FIREWALL_LOG`, and Wazuh can collect them too; pick one path.
12. Decide whether lab hosts are VMs (UFW per host) or containers (`DOCKER-USER` rules), since this changes how firewall profiles are applied.
13. Decide whether Sysmon runs as Sysmon for Linux on lab hosts or on a Windows synthetic host, depending on the scenario.
14. Size the demo VM for Arkime's search backend and MISP, or run them on a second machine.
15. Confirm ownership of the unassigned work in Section 21.3.

---

## 20. Final Recommendation

Build PHANTOM in this order:

**BlackSpider + egress firewall + UFW baseline → canonical ingestion → PostgreSQL persistence → investigation timeline → evidence correlation → explainable risk → Suricata, Zeek, Wazuh → bounded controller → osquery, Falco, Sysmon, MISP → Arkime → optional LLM.**

Do not begin with a large dashboard, a graph database, a multi-agent architecture or a broad collection of integrations. The project becomes credible when it can demonstrate one real sensor event moving through a reliable pipeline into an explainable investigation, followed by one safe and verified deception action.

The first milestone is not “AI-powered adaptive defense.” It is a working, traceable evidence pipeline.

---

## 21. Team Ownership and Task Split

### 21.1 Ownership

| Member | Owns | Role summary |
|---|---|---|
| **Kishanth** | BlackSpider, its egress firewall and adapter; core backend *(proposed, see 21.3)* | Primary sensor and the evidence pipeline it feeds |
| **Dharshan** | Wazuh, Suricata, UFW, MISP, Arkime; firewall profiles | Network and host detection, perimeter, enrichment, packet capture |
| **Amirtha** | Frontend application; Zeek, Sysmon | The analyst app's data and behavior; network metadata and process telemetry |
| **Kesivarshni** | UI design and component library; osquery, Falco | How the product looks and reads; host state, verification and container runtime |

**Frontend vs UI.** Kesivarshni owns *what the analyst sees*: wireframes, design tokens (Tailwind theme), and stateless, reusable components with documented props. Amirtha owns *how the app works*: routing, API client, state, WebSocket updates, and wiring Kesivarshni's components to live data, including the React Flow graph logic. If a change touches data or state it is Amirtha's; if it touches only appearance it is Kesivarshni's.

**Every sensor owner delivers the same four things:** deployment configuration (with any capability exceptions documented), an adapter in `phantom-ingestion` that maps to the canonical schema, recorded fixtures with adapter tests, and a health/last-seen signal. Kishanth reviews each adapter against the schema.

### 21.2 Tasks by member and phase

#### Kishanth: BlackSpider and evidence pipeline

| Phase | Tasks | Done when |
|---|---|---|
| P0 | Confirm BlackSpider's real output formats (`auth_events`, `command_telemetry`, `network_attempts`, `detections`, `intent_output_log`) and settle Section 19 items 1–2 | Formats documented with sample records |
| P0 | Run BlackSpider with `deploy/egress-firewall.sh apply` and pass the decoy egress tests in 14.2 | Outbound attempts fail and are logged |
| P0 | Define canonical schema v1 and the adapter interface; share it before other adapters start | Schema reviewed by Dharshan and Amirtha |
| P0 | BlackSpider adapter: tail JSONL files restart-safely and follow BlackSpider's file rotation without losing or duplicating lines; map intent output to `predicted` and detections to `inferred` | Adapter tests pass on recorded fixtures, including a rotation case |
| P0 | Persistence, deduplication, investigation records | P0 exit condition met |
| P1 | Session/asset correlation, evidence links, deterministic risk and confidence, correlation tests | P1 exit condition met |
| P2 | Cross-sensor correlation; controller core (allowlist, idempotency, cooldowns, audit) | A policy runs once, is verified and audited |
| P3 | ATT&CK context from BlackSpider's pinned mappings | Shown with its source |

#### Dharshan: Wazuh, Suricata, UFW, MISP, Arkime

| Phase | Tasks | Done when |
|---|---|---|
| P0 | UFW baseline (Section 11.4): admin SSH first, then default deny; bind published ports; check coexistence with BlackSpider's egress chains | Isolation tests in 14.2 pass from another machine |
| P1 | Suricata on `br-honeynet` in IDS mode: EVE JSON with Community ID, ET Open rules via `suricata-update`, local rules for traffic to decoys; Suricata adapter | Fixture tests pass; a decoy probe produces an alert in PHANTOM |
| P1 | Wazuh manager (no indexer or dashboard), agents on lab hosts, active response off, decoders for `[UFW BLOCK]` and `BLACKSPIDER_EGRESS_DROP`; Wazuh adapter; Wazuh does not forward Suricata or Sysmon events | Firewall blocks appear in PHANTOM as `firewall_block` events, each stored once |
| P2 | Firewall profiles (`baseline`, `isolate-host`, `expose-decoy`) and the typed executor | Profiles apply, read back, and never cut sensor telemetry |
| P2 | MISP instance, feeds, and an enrichment client writing `enrichments` records | Enrichment shown as context; never counted as observed |
| P3 | Arkime capture and viewer; `pcap_refs` keyed by Community ID | "Open in Arkime" works for a demo flow |
| P3 | Lead the isolation and segmentation test run | All 14.2 network tests pass |

#### Amirtha: frontend, Zeek, Sysmon

| Phase | Tasks | Done when |
|---|---|---|
| P0 | React + TypeScript app scaffold, routing, typed API client from `phantom-api-contracts` (with mocks until the API is live) | App runs against mocks |
| P0 | Investigation timeline, provenance panel, sensor health view | A real BlackSpider event is visible with provenance |
| P1 | Investigation graph (React Flow) sharing selection state with timeline and evidence panel; WebSocket updates with cursor-based resume | Selecting in one view selects in all; reconnect loses nothing |
| P1 | Zeek on `br-honeynet` with JSON logs and Community ID; Zeek adapter | Zeek and Suricata records of one flow link by Community ID |
| P2 | Sysmon on non-honeypot lab hosts (Section 19, item 13); Sysmon adapter | Process events with GUIDs appear in investigations |
| P2 | Firewall-state view, MISP enrichment display, controller and audit screen data | Screens show live data |
| P3 | Arkime links, reports and export | Report exports from a demo investigation |

#### Kesivarshni: UI, osquery, Falco

| Phase | Tasks | Done when |
|---|---|---|
| P0 | Wireframes for the five screens, investigation workspace first | Team agrees on layouts |
| P0 | Design tokens and component library: event card, evidence-type badge, provenance block, sensor health chip | Amirtha uses components without restyling |
| P0 | Visual rules: observed, correlated, inferred and predicted look different by more than color alone; risk and confidence are never merged into one gauge | Rules documented and applied |
| P1 | Graph visual language for each node and edge type; keyboard and contrast accessibility | Graph readable without a legend lookup |
| P2 | osquery on lab hosts: scheduled state queries plus controller verification queries (`listening_ports`, `processes`, `iptables`); osquery adapter | Controller verification uses osquery results |
| P2 | Falco on the lab host with rules tuned for lab containers, JSON output, no response actions; Falco adapter | A shell spawned in a lab container appears in PHANTOM |
| P3 | Demo polish, report layout, metrics view | Demo runs end to end on the final UI |

### 21.3 Unassigned work (proposed owners: confirm as a team)

These items were not assigned. The proposals below follow from who already owns the nearest work.

| Work | Proposed owner | Reason |
|---|---|---|
| Core backend: `phantom-api`, `phantom-worker`, storage, migrations, correlation, risk, controller core | Kishanth | The P0 exit condition runs straight from the BlackSpider adapter through this code |
| API authentication and RBAC | Kishanth | Lives in `phantom-api` |
| Docker Compose, lab networks, VM sizing | Dharshan | Tied to UFW, capture interfaces and segmentation |
| Synthetic enterprise model and scenario ground truth | Kishanth with Dharshan | Correlation tests and the demo depend on it |
| Optional LLM layer | Undecided | Decide after P2 (Section 19, item 10) |

Kishanth carries the most critical-path work. If P0 slips, move the controller core to Dharshan, who already owns the firewall executor.

### 21.4 Handoffs between members

| From → To | Deliverable | Needed by |
|---|---|---|
| Kishanth → all sensor owners | Canonical schema v1 and adapter interface | Start of P0 |
| Kishanth → Amirtha | API contracts and mock responses | Start of P0 |
| Kesivarshni → Amirtha | Design tokens and components with documented props | Mid P0 |
| Sensor owners → Kishanth | Adapter, fixtures and tests for each sensor | End of the sensor's phase |
| Dharshan → Kishanth | Firewall profile definitions and executor interface | Start of P2 |
| Kesivarshni → Kishanth | osquery verification queries | Start of P2 |
| Dharshan → Amirtha | Arkime session URL pattern | Start of P3 |

---

## Appendix A — Glossary

| Term | Meaning |
|---|---|
| Decoy | A synthetic asset or service designed to attract and observe interaction |
| Sensor | A component that records activity and emits observations |
| Raw event | Original sensor record before PHANTOM normalization |
| Canonical event | Normalized event following PHANTOM's versioned schema |
| Evidence | An observation or derived item supporting an investigation |
| Correlation | A documented relationship between observations |
| Inference | A conclusion derived from available evidence |
| Prediction | A model-generated possibility about behavior |
| Risk | Significance of supported behavior under documented rules |
| Confidence | Strength of the evidence supporting a conclusion |
| Policy | A predefined condition and approved response |
| Idempotency | Property that prevents repeating the same operation from creating duplicate effects |
| Provenance | Information describing where evidence came from and how it was processed |
| UFW | Uncomplicated Firewall, a front end to the Linux kernel firewall; PHANTOM's host perimeter |
| `DOCKER-USER` | iptables chain Docker evaluates before its own rules; where container traffic must be filtered |
| IDS | Intrusion detection system: alerts on traffic but does not block it (Suricata's mode here) |
| EVE JSON | Suricata's JSON event output format |
| Community ID | A standard hash of a flow's 5-tuple, used to join Suricata, Zeek and Arkime records |
| Active response | Wazuh feature that runs actions on alerts; disabled in PHANTOM |
| Enrichment | External context (for example from MISP) attached to evidence without changing it |
| PCAP | Packet capture: recorded raw network traffic, stored in Arkime |

## Appendix B — Reference Architecture Status

This document describes a **proposed architecture**. It does not imply that every component, API, control, integration or metric is already implemented. Mark each feature as `planned`, `in progress`, `implemented` or `verified` in the project tracker. Only use `verified` after a reproducible test demonstrates the behavior.
