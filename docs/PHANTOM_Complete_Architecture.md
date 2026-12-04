# PHANTOM — Complete System Architecture

**Version:** 2.0  
**Date:** 04 December 2026  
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
- Add network context through Zeek.
- Add host context through osquery where useful.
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
        BS["BlackSpider"]
        ZK["Zeek"]
        OQ["osquery"]
        ENV --> BS
        ENV --> ZK
        ENV --> OQ
    end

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
    ZK --> AD
    OQ --> AD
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

| Sensor | Primary role | Initial priority |
|---|---|---:|
| BlackSpider | SSH deception, command/session behavior and syscall observations | P0 |
| Zeek | Network metadata and protocol-level context | P1 |
| osquery | Host state, process, service and connection context | P2 |
| MISP | Optional threat-intelligence enrichment | Optional |

**BlackSpider** is the primary behavioral deception sensor. PHANTOM should add cross-sensor context and evidence correlation rather than duplicate BlackSpider's internal classifier.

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
- Sensor session ID.
- Stable synthetic asset ID.
- Explicit identity ID.
- Source and destination tuple combined with a time interval and supporting session context.
- Process or connection identifiers where available.
- Explicit relationships from the synthetic environment model.

Do not merge events simply because they share an IP address or occur close together in time.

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

This is an illustrative contract. Actual fields should be finalized against the real BlackSpider, Zeek and osquery payloads. Version the schema from the beginning.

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
| Database access | SQLx or Diesel; choose one |
| Frontend | React + TypeScript |
| Styling | Tailwind CSS |
| Investigation graph | React Flow |
| Real-time updates | WebSockets |
| Deployment | Docker Compose |
| Optional intelligence | Local or API-hosted LLM |

Do not use both SQLx and Diesel in the same initial backend without a concrete reason.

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
   - Evidence details and provenance.
   - Risk and confidence explanation.
   - Intelligence summary.
   - Related assets and sessions.

3. **Deception environment**
   - Synthetic assets.
   - Decoy inventory.
   - Asset relationships.
   - Active decoy profiles.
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
- `blackspider`
- `zeek` (later phase)
- `osquery` (later phase)
- `synthetic-enterprise`
- `attack-simulator` (test environment only)

### 11.2 Network segmentation

```mermaid
flowchart LR
    subgraph LAB["ISOLATED LAB"]
        HOSTS["Synthetic hosts"]
        DECOYS["Decoy services"]
        SENSORS["BlackSpider / Zeek / osquery"]
        HOSTS --- DECOYS
        HOSTS --- SENSORS
    end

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
    BROWSER -->|"TLS / authenticated API"| API
    POLICY -->|"Allowlisted lab-only control"| DECOYS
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
2. **Adapter tests:** recorded BlackSpider, Zeek and osquery fixtures.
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

### 14.3 Definition of done for the core demonstration

A controlled interaction with the BlackSpider deception service produces a real event; PHANTOM validates and persists it; the event appears in an investigation timeline with source provenance; and the analyst can inspect the underlying evidence.

This is the minimum credible proof that PHANTOM works.

---

## 15. Implementation Roadmap

### P0 — Working evidence pipeline

- Create backend and database.
- Implement canonical event schema.
- Build BlackSpider adapter.
- Persist real sensor events.
- Create investigation records.
- Build basic timeline dashboard.
- Display provenance and sensor health.

**Exit condition:** A real BlackSpider event is visible in a PHANTOM investigation.

### P1 — Explainable investigations

- Add session and synthetic asset correlation.
- Add evidence links.
- Build investigation graph.
- Add deterministic risk and confidence.
- Add correlation tests.

**Exit condition:** A repeatable scenario creates explainable, evidence-backed links.

### P2 — Multi-sensor context and bounded adaptation

- Integrate Zeek.
- Integrate osquery if useful to the selected scenario.
- Add cross-sensor correlation.
- Implement allowlisted controller actions.
- Add verification, idempotency and audit.

**Exit condition:** A supported evidence pattern triggers a safe lab-only action, and PHANTOM verifies and records the outcome.

### P3 — Intelligence and polish

- Add evidence-grounded LLM summaries.
- Add ATT&CK context where supported.
- Add reports and export.
- Improve metrics and interface.
- Run end-to-end and isolation tests.

**Exit condition:** An analyst can investigate, explain and report a scenario without relying on unsupported claims.

---

## 16. Demo Scenario

Use a deterministic, isolated scenario:

1. Start the synthetic enterprise and PHANTOM services.
2. Confirm BlackSpider is healthy.
3. Generate a controlled interaction with a decoy SSH service.
4. Observe the session and command events.
5. Ingest and persist the events.
6. Create or update an investigation.
7. Show the timeline and raw-event provenance.
8. Show only correlations supported by session or asset context.
9. Display the risk rules and confidence separately.
10. Trigger one predefined, lab-only deception policy.
11. Verify the environment configuration changed as expected.
12. Show the policy execution and audit record.
13. Optionally generate an evidence-grounded investigation summary.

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
| Network sensor | Zeek | Adds network context without duplicating BlackSpider |
| Host sensor | osquery | Adds host context when scenario requires it |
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
3. Decide whether SQLx or Diesel will be used; do not use both without a clear reason.
4. Define the canonical schema against real sensor payloads.
5. Define the synthetic enterprise scenario and its ground truth.
6. Define risk rules and weights using repeatable tests.
7. Define the exact allowlisted controller actions.
8. Validate network isolation with actual connectivity tests.
9. Decide whether Zeek and osquery add enough value to the chosen demo.
10. Decide whether an LLM is necessary after the evidence workflow works.

---

## 20. Final Recommendation

Build PHANTOM in this order:

**BlackSpider → canonical ingestion → PostgreSQL persistence → investigation timeline → evidence correlation → explainable risk → bounded controller → additional sensors → optional LLM.**

Do not begin with a large dashboard, a graph database, a multi-agent architecture or a broad collection of integrations. The project becomes credible when it can demonstrate one real sensor event moving through a reliable pipeline into an explainable investigation, followed by one safe and verified deception action.

The first milestone is not “AI-powered adaptive defense.” It is a working, traceable evidence pipeline.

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

## Appendix B — Reference Architecture Status

This document describes a **proposed architecture**. It does not imply that every component, API, control, integration or metric is already implemented. Mark each feature as `planned`, `in progress`, `implemented` or `verified` in the project tracker. Only use `verified` after a reproducible test demonstrates the behavior.
