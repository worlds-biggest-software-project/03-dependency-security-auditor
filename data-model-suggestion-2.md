# Data Model Suggestion 2: Event-Sourced / Audit-First

> Project: Dependency Security Auditor · Created: 2026-05-11

## Philosophy

The Event-Sourced model treats every state change in the SCA platform as an immutable event appended to a log. The event store is the single source of truth; all queryable state (dashboards, finding lists, risk scores) is derived by replaying or projecting events into materialised read models. This pattern is directly inspired by CQRS (Command Query Responsibility Segregation) as described by Martin Fowler and Greg Young.

In a security context, this approach is transformative. Regulatory frameworks like NIST SP 800-218 (SSDF) and the EU Cyber Resilience Act require demonstrable proof that vulnerabilities were detected, triaged, and remediated within specific timeframes. An event-sourced system provides this intrinsically: the event log IS the audit trail. There is no separate "audit_log" table that might drift from the real data -- the events ARE the real data. You can answer questions like "what was the risk posture of Project X on March 15th?" by replaying events up to that timestamp.

The trade-off is complexity. Writes are simple (append an event), but reads require materialised views that must be kept in sync with the event stream. Schema evolution of events requires careful versioning. However, for a security platform where "prove what you knew and when you knew it" is a core requirement, this approach delivers unmatched auditability.

**Best for:** Compliance-heavy environments (federal contractors, EU CRA subjects, regulated industries) where tamper-evident audit trails and temporal queries are non-negotiable requirements.

**Trade-offs:**
- (+) Perfect audit trail: every state change is recorded with timestamp, actor, and context
- (+) Temporal queries: reconstruct system state at any historical point in time
- (+) Tamper-evident: cryptographic hash chains make event modification detectable
- (+) Natural fit for NIST SSDF PW.4, EU CRA vulnerability reporting (24-hour deadline)
- (+) Event replay enables AI/ML analysis of vulnerability management patterns
- (-) Higher implementation complexity: requires event store + materialised read models
- (-) Eventually consistent read models may show stale data briefly
- (-) Event schema evolution requires versioning strategy (upcasting)
- (-) Storage grows linearly with activity; snapshotting needed for performance
- (-) Debugging requires understanding event replay, not just inspecting current state

---

## Standards Alignment

| Standard | How It's Used |
|----------|---------------|
| NIST SP 800-218 (SSDF) | Event log provides verifiable evidence of PW.4 compliance (component vetting) |
| EU CRA (Directive 2024/2847) | 24-hour vulnerability reporting to ENISA: event timestamps prove disclosure timing |
| CISA KEV | `kev_status_changed` events track when KEV inclusion was detected and remediated |
| EPSS v4 (FIRST) | `epss_score_updated` events capture daily score changes for trend analysis |
| CVSS v3.1 | Score changes tracked as `vulnerability_score_updated` events |
| SLSA v1.1 | Provenance verification results stored as `attestation_verified` events |
| OSV Schema | Vulnerability ingestion stored as `vulnerability_discovered` events |
| CycloneDX / SPDX | SBOM generation stored as `sbom_generated` events with format metadata |

---

## Event Store (Core)

### Event Log

```sql
-- The append-only event store. This is the source of truth.
CREATE TABLE event_store (
    event_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    stream_id       UUID NOT NULL,          -- aggregate root ID (project, finding, etc.)
    stream_type     TEXT NOT NULL,           -- 'PROJECT', 'FINDING', 'VULNERABILITY', 'POLICY', 'SCAN'
    event_type      TEXT NOT NULL,           -- e.g. 'finding.created', 'finding.triaged', 'scan.completed'
    event_version   INTEGER NOT NULL,        -- schema version of this event type
    sequence_num    BIGINT NOT NULL,         -- ordering within the stream
    payload         JSONB NOT NULL,          -- event-specific data
    metadata        JSONB NOT NULL DEFAULT '{}',
    -- Example metadata: {"actor_id": "uuid", "actor_email": "...", "ip": "...", "source": "api"}
    correlation_id  UUID,                    -- links related events (e.g. all events from one scan)
    causation_id    UUID,                    -- the event that caused this event
    hash            TEXT NOT NULL,           -- SHA-256 of (previous_hash + payload), tamper detection
    previous_hash   TEXT,                    -- hash of the preceding event in this stream
    occurred_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (stream_id, sequence_num)
);

-- Append-only: no UPDATE or DELETE operations permitted.
-- Enforce via database trigger or application-level constraint.

CREATE INDEX idx_es_stream ON event_store(stream_id, sequence_num);
CREATE INDEX idx_es_type ON event_store(event_type);
CREATE INDEX idx_es_occurred ON event_store(occurred_at);
CREATE INDEX idx_es_correlation ON event_store(correlation_id);
CREATE INDEX idx_es_stream_type ON event_store(stream_type, occurred_at);
```

### Event Type Catalog

```sql
-- Registry of all known event types and their JSON schemas
CREATE TABLE event_type_registry (
    event_type      TEXT PRIMARY KEY,
    description     TEXT NOT NULL,
    payload_schema  JSONB NOT NULL,          -- JSON Schema for validation
    version         INTEGER NOT NULL DEFAULT 1,
    deprecated      BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

### Stream Snapshots (Performance Optimisation)

```sql
-- Periodic snapshots to avoid replaying entire event history
CREATE TABLE stream_snapshot (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    stream_id       UUID NOT NULL,
    stream_type     TEXT NOT NULL,
    snapshot_data   JSONB NOT NULL,           -- serialised aggregate state
    last_sequence   BIGINT NOT NULL,          -- snapshot is valid up to this sequence
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_snapshot_stream ON stream_snapshot(stream_id, last_sequence DESC);
```

---

## Event Types

The following event types define the vocabulary of the system. Each event is self-contained with all data needed to understand what happened.

### Scan Events

```
scan.initiated
  payload: { project_id, scan_type, trigger, branch, commit_sha, pr_number }

scan.completed
  payload: { project_id, scan_id, total_components, total_vulnerabilities,
             critical: N, high: N, medium: N, low: N, gate_passed: bool,
             duration_ms, component_ids: [...], sbom_format, sbom_hash }

scan.failed
  payload: { project_id, scan_id, error_message, error_code }
```

### Finding Events

```
finding.created
  payload: { project_id, component_purl, component_version, vulnerability_source_id,
             cvss_score, cvss_vector, epss_score, in_kev, risk_score,
             reachability, call_chain: [...] }

finding.triaged
  payload: { previous_status, new_status, reason, triaged_by }

finding.suppressed
  payload: { reason, suppressed_by, expiry_date }

finding.resolved
  payload: { resolution_type, fix_version, fix_pr_url, resolved_by }

finding.reopened
  payload: { reason, reopened_by }

finding.reachability_updated
  payload: { previous: 'UNKNOWN', new: 'REACHABLE', call_chain: [...] }

finding.risk_score_updated
  payload: { previous_score, new_score, factors: { cvss, epss, kev, reachability } }
```

### Vulnerability Events

```
vulnerability.discovered
  payload: { source, source_id, title, description, cvss_v3_vector, cvss_v3_score,
             affected_ecosystems: [...], affected_ranges: [...] }

vulnerability.updated
  payload: { source_id, changed_fields: { field: { old, new } } }

vulnerability.kev_added
  payload: { cve_id, kev_date_added, kev_due_date, kev_ransomware }

vulnerability.epss_updated
  payload: { cve_id, previous_score, new_score, previous_percentile, new_percentile,
             score_date }

vulnerability.patch_published
  payload: { source_id, fixed_version, patch_url, changelog_url }
```

### Policy Events

```
policy.created
  payload: { organization_id, name, natural_language_rule, compiled_rule }

policy.evaluated
  payload: { scan_id, project_id, policy_id, result: 'PASS'|'FAIL',
             violations: [...] }

policy.violation_detected
  payload: { scan_id, project_id, policy_id, finding_id, violation_detail }
```

### SBOM Events

```
sbom.generated
  payload: { project_id, scan_id, format, spec_version, component_count,
             content_hash, storage_url }

sbom.exported
  payload: { project_id, sbom_id, format, requested_by, recipient }
```

---

## Materialised Read Models

These tables are derived from the event store and can be rebuilt at any time by replaying events. They exist solely to serve queries efficiently.

### Current Findings (Read Model)

```sql
CREATE TABLE rm_finding (
    finding_id      UUID PRIMARY KEY,       -- matches stream_id from events
    project_id      UUID NOT NULL,
    component_purl  TEXT NOT NULL,
    component_ecosystem TEXT NOT NULL,
    component_name  TEXT NOT NULL,
    component_version TEXT NOT NULL,
    vulnerability_source TEXT NOT NULL,
    vulnerability_source_id TEXT NOT NULL,
    vulnerability_title TEXT,

    -- Current scores
    cvss_score      NUMERIC(3,1),
    epss_score      NUMERIC(6,5),
    risk_score      NUMERIC(5,2),
    in_kev          BOOLEAN NOT NULL DEFAULT false,
    reachability    TEXT DEFAULT 'UNKNOWN',

    -- Current status
    status          TEXT NOT NULL DEFAULT 'OPEN',
    suppressed      BOOLEAN NOT NULL DEFAULT false,

    -- Fix info
    fix_available   BOOLEAN,
    fix_version     TEXT,
    fix_pr_url      TEXT,

    -- Timestamps (derived from events)
    first_detected_at TIMESTAMPTZ NOT NULL,
    last_updated_at TIMESTAMPTZ NOT NULL,
    resolved_at     TIMESTAMPTZ,
    triaged_at      TIMESTAMPTZ,
    triaged_by      UUID,

    -- Event tracking
    last_event_sequence BIGINT NOT NULL      -- for idempotent projection
);

CREATE INDEX idx_rmf_project ON rm_finding(project_id);
CREATE INDEX idx_rmf_status ON rm_finding(project_id, status);
CREATE INDEX idx_rmf_risk ON rm_finding(project_id, risk_score DESC);
CREATE INDEX idx_rmf_vuln ON rm_finding(vulnerability_source_id);
```

### Current Project Summary (Read Model)

```sql
CREATE TABLE rm_project_summary (
    project_id      UUID PRIMARY KEY,
    organization_id UUID NOT NULL,
    name            TEXT NOT NULL,
    total_components INTEGER NOT NULL DEFAULT 0,
    total_findings  INTEGER NOT NULL DEFAULT 0,
    open_critical   INTEGER NOT NULL DEFAULT 0,
    open_high       INTEGER NOT NULL DEFAULT 0,
    open_medium     INTEGER NOT NULL DEFAULT 0,
    open_low        INTEGER NOT NULL DEFAULT 0,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    resolved_count  INTEGER NOT NULL DEFAULT 0,
    mean_time_to_remediate_hours NUMERIC(10,2),
    last_scan_at    TIMESTAMPTZ,
    last_scan_passed BOOLEAN,
    risk_trend       TEXT,          -- 'IMPROVING', 'STABLE', 'DEGRADING'
    last_event_sequence BIGINT NOT NULL
);

CREATE INDEX idx_rmps_org ON rm_project_summary(organization_id);
```

### Vulnerability Intelligence (Read Model)

```sql
CREATE TABLE rm_vulnerability (
    vulnerability_id UUID PRIMARY KEY,
    source          TEXT NOT NULL,
    source_id       TEXT NOT NULL,
    title           TEXT,
    cvss_v3_score   NUMERIC(3,1),
    cvss_severity   TEXT,
    latest_epss     NUMERIC(6,5),
    epss_trend      TEXT,          -- 'RISING', 'STABLE', 'FALLING'
    in_kev          BOOLEAN NOT NULL DEFAULT false,
    kev_due_date    DATE,
    patch_available BOOLEAN,
    affected_project_count INTEGER NOT NULL DEFAULT 0,
    aliases         TEXT[],        -- array of alias IDs
    published_at    TIMESTAMPTZ,
    last_event_sequence BIGINT NOT NULL,
    UNIQUE (source, source_id)
);

CREATE INDEX idx_rmv_source_id ON rm_vulnerability(source_id);
CREATE INDEX idx_rmv_severity ON rm_vulnerability(cvss_severity);
CREATE INDEX idx_rmv_kev ON rm_vulnerability(in_kev) WHERE in_kev = true;
```

### Compliance Timeline (Read Model)

```sql
-- Optimised for regulatory reporting queries
CREATE TABLE rm_compliance_timeline (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL,
    organization_id UUID NOT NULL,
    event_type      TEXT NOT NULL,
    vulnerability_source_id TEXT,
    finding_id      UUID,
    scan_id         UUID,
    summary         TEXT NOT NULL,   -- human-readable description
    compliance_relevance TEXT,       -- 'EU_CRA', 'NIST_SSDF', 'KEV_MANDATE', 'INTERNAL'
    occurred_at     TIMESTAMPTZ NOT NULL,
    last_event_sequence BIGINT NOT NULL
);

CREATE INDEX idx_rct_project ON rm_compliance_timeline(project_id, occurred_at);
CREATE INDEX idx_rct_org ON rm_compliance_timeline(organization_id, occurred_at);
CREATE INDEX idx_rct_compliance ON rm_compliance_timeline(compliance_relevance, occurred_at);
```

---

## Projection Infrastructure

```sql
-- Tracks which read model has processed events up to which point
CREATE TABLE projection_checkpoint (
    projection_name TEXT PRIMARY KEY,       -- 'rm_finding', 'rm_project_summary', etc.
    last_event_id   UUID,
    last_sequence   BIGINT NOT NULL DEFAULT 0,
    last_processed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    status          TEXT NOT NULL DEFAULT 'RUNNING',  -- 'RUNNING', 'PAUSED', 'REBUILDING'
    error_message   TEXT
);

-- Dead letter queue for events that failed projection
CREATE TABLE projection_dead_letter (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    projection_name TEXT NOT NULL,
    event_id        UUID NOT NULL,
    error_message   TEXT NOT NULL,
    retry_count     INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

---

## Example Queries

### Temporal Query: Risk Posture at a Point in Time

```sql
-- What was the finding status for Project X on 2026-03-15?
-- Replay all finding events up to that date
WITH finding_events AS (
    SELECT
        stream_id AS finding_id,
        event_type,
        payload,
        occurred_at,
        ROW_NUMBER() OVER (
            PARTITION BY stream_id
            ORDER BY sequence_num DESC
        ) AS rn
    FROM event_store
    WHERE stream_type = 'FINDING'
      AND occurred_at <= '2026-03-15T23:59:59Z'
      AND payload->>'project_id' = '<project-uuid>'
)
SELECT
    finding_id,
    payload->>'vulnerability_source_id' AS cve,
    payload->>'component_purl' AS component,
    CASE event_type
        WHEN 'finding.created' THEN 'OPEN'
        WHEN 'finding.triaged' THEN payload->>'new_status'
        WHEN 'finding.resolved' THEN 'RESOLVED'
        WHEN 'finding.reopened' THEN 'OPEN'
        ELSE 'UNKNOWN'
    END AS status_at_date
FROM finding_events
WHERE rn = 1;
```

### Compliance Query: Mean Time to Remediate

```sql
-- Calculate MTTR from finding.created to finding.resolved events
WITH created AS (
    SELECT stream_id, occurred_at AS created_at
    FROM event_store
    WHERE event_type = 'finding.created'
),
resolved AS (
    SELECT stream_id, occurred_at AS resolved_at
    FROM event_store
    WHERE event_type = 'finding.resolved'
)
SELECT
    AVG(EXTRACT(EPOCH FROM (r.resolved_at - c.created_at)) / 3600) AS avg_mttr_hours,
    PERCENTILE_CONT(0.5) WITHIN GROUP (
        ORDER BY EXTRACT(EPOCH FROM (r.resolved_at - c.created_at)) / 3600
    ) AS median_mttr_hours,
    COUNT(*) AS resolved_count
FROM created c
JOIN resolved r ON c.stream_id = r.stream_id;
```

### Audit Query: Complete History of a Finding

```sql
-- Full lifecycle of a specific finding
SELECT
    event_type,
    payload,
    metadata->>'actor_email' AS actor,
    occurred_at
FROM event_store
WHERE stream_id = '<finding-uuid>'
ORDER BY sequence_num;
```

---

## Table Count Summary

| Category | Tables | Notes |
|----------|--------|-------|
| Event Store (Write) | 3 | Event log, type registry, snapshots |
| Read Models (Query) | 4 | Findings, project summary, vulnerabilities, compliance timeline |
| Projection Infrastructure | 2 | Checkpoints + dead letter queue |
| **Total** | **9** | Plus application-level tables for org/user/policy (not event-sourced) |

---

## Key Design Decisions

1. **Append-only event store as source of truth**: No UPDATE or DELETE on the `event_store` table. A database trigger or RLS policy enforces immutability. All current state is derived by projecting events into read models.

2. **Cryptographic hash chain for tamper evidence**: Each event includes a SHA-256 hash of `(previous_hash + payload)`. If an auditor or regulator needs to verify the integrity of the audit trail, they can verify the hash chain from any starting point. This satisfies NIST SP 800-218 evidence requirements.

3. **Correlation and causation IDs**: The `correlation_id` links all events triggered by a single scan (scan initiated, findings created, policy evaluated). The `causation_id` links an effect to its cause (a `finding.risk_score_updated` event caused by a `vulnerability.epss_updated` event). This enables rich causal analysis for incident investigation.

4. **Read models are disposable and rebuildable**: If a read model becomes corrupted or a new query pattern is needed, the model can be dropped and rebuilt from the event store. The `projection_checkpoint` table tracks replay progress so rebuilds can be done incrementally.

5. **Not everything is event-sourced**: Reference data (organizations, users, policies) uses standard CRUD tables. Only domain entities with audit and temporal requirements (findings, scans, vulnerabilities) are event-sourced. This pragmatic hybrid avoids unnecessary complexity for static reference data.

6. **Event versioning via `event_version`**: When event schemas evolve (e.g., adding a new field to `finding.created`), the `event_version` field allows the projection layer to apply the correct deserialization logic. Old events are never modified; new versions are upcasted during replay.

7. **Compliance timeline as a first-class read model**: The `rm_compliance_timeline` table is purpose-built for regulatory reporting. It tags events with their compliance relevance (EU CRA, NIST SSDF, KEV mandate) so compliance officers can generate evidence reports without understanding the full event model.

8. **Snapshotting for performance**: For streams with thousands of events (long-lived projects), the `stream_snapshot` table stores periodic state snapshots. Replay starts from the latest snapshot rather than event zero, keeping projection rebuild times bounded.
