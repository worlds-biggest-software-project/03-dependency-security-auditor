# Data Model Suggestion 3: Hybrid Relational + JSONB

> Project: Dependency Security Auditor · Created: 2026-05-11

## Philosophy

The Hybrid Relational + JSONB model keeps the structural backbone of a relational database -- projects, components, vulnerabilities, findings linked by foreign keys -- but pushes ecosystem-specific, rapidly evolving, and variable-structure data into JSONB columns. This approach recognises a fundamental tension in the SCA domain: the core workflow (scan, detect, triage, fix) is stable across ecosystems, but the metadata varies wildly.

An npm package has `funding`, `engines`, and `peerDependencies`. A Maven artifact has `groupId`, `artifactId`, `classifier`, and `exclusions`. A Cargo crate has `features`, `edition`, and `build-dependencies`. A Go module has `retract` directives and `toolchain` constraints. Attempting to normalise all of these into columns across a single `component` table leads to either hundreds of nullable columns or an explosion of ecosystem-specific child tables. JSONB avoids this entirely: the core columns capture what every component has (name, version, ecosystem, license), and the `ecosystem_metadata` JSONB column captures everything specific to that ecosystem.

This pattern is proven at scale by platforms like GitHub (which stores package metadata as JSONB in their Advisory/Dependabot system) and Dependency-Track v5 (which moved toward JSONB for flexible vulnerability data). PostgreSQL's GIN indexes on JSONB provide efficient querying without sacrificing the flexibility.

**Best for:** Rapid MVP development and multi-ecosystem SCA platforms where ecosystem coverage is a competitive advantage and new package managers are added frequently.

**Trade-offs:**
- (+) New ecosystems can be added without schema migrations
- (+) Ecosystem-specific metadata is preserved losslessly from source (npm registry, PyPI API, etc.)
- (+) Fewer tables than fully normalised model; simpler JOINs for common queries
- (+) JSONB containment queries (`@>`) are fast with GIN indexes
- (+) Natural representation for nested data (dependency trees, call chains, policy rules)
- (-) JSONB fields lack database-enforced type safety; validation shifts to application layer
- (-) JSONB query syntax is more complex than simple WHERE clauses
- (-) Harder to enforce NOT NULL or UNIQUE constraints on JSONB subfields
- (-) Risk of schema drift: different records may store the same concept under different keys
- (-) Reporting/BI tools may struggle with JSONB columns

---

## Standards Alignment

| Standard | How It's Used |
|----------|---------------|
| PURL (ECMA-427) | Canonical component identity in relational `purl` column |
| CPE (NIST) | Secondary identity in relational `cpe` column |
| OSV Schema | Vulnerability data ingested directly into JSONB `osv_data` column, preserving full fidelity |
| CycloneDX 1.5 | Component metadata stored in `ecosystem_metadata` JSONB, enabling lossless round-trip SBOM generation |
| SPDX 2.3 | License expressions in relational column; package relationships in JSONB |
| CVSS v3.1 | Score and vector in relational columns; environmental overrides in JSONB |
| EPSS v4 | Current score in relational column; historical scores in JSONB array |
| CISA KEV | KEV fields in relational columns for fast filtering |
| SLSA v1.1 | Full attestation payload stored as JSONB in provenance table |

---

## Core Tables

### Organizations and Projects

```sql
CREATE TABLE organization (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL UNIQUE,
    settings        JSONB NOT NULL DEFAULT '{}',
    -- Example settings: {
    --   "default_scan_schedule": "0 2 * * *",
    --   "notification_channels": ["slack", "email"],
    --   "auto_create_fix_prs": true,
    --   "risk_score_weights": {"cvss": 0.3, "epss": 0.3, "kev": 0.2, "reachability": 0.2}
    -- }
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE project (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL,
    description     TEXT,
    vcs_config      JSONB NOT NULL DEFAULT '{}',
    -- Example: {
    --   "provider": "github",
    --   "repo_url": "https://github.com/org/repo",
    --   "default_branch": "main",
    --   "installation_id": "12345",
    --   "pr_decoration": true,
    --   "auto_fix": { "enabled": true, "max_prs": 5, "automerge_patch": true }
    -- }
    ecosystems      TEXT[] NOT NULL DEFAULT '{}',  -- ['npm', 'pypi'] for fast filtering
    tags            TEXT[] NOT NULL DEFAULT '{}',
    last_scan_at    TIMESTAMPTZ,
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, slug)
);

CREATE INDEX idx_project_org ON project(organization_id);
CREATE INDEX idx_project_ecosystems ON project USING gin(ecosystems);
CREATE INDEX idx_project_tags ON project USING gin(tags);
```

### Components

```sql
CREATE TABLE component (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Relational core (queryable, indexed, constrained)
    purl            TEXT,
    cpe             TEXT,
    ecosystem       TEXT NOT NULL,
    namespace       TEXT,
    name            TEXT NOT NULL,
    version         TEXT NOT NULL,
    license_spdx    TEXT,

    -- Integrity hashes (relational for lookup)
    hash_sha256     TEXT,

    -- Ecosystem-specific metadata (JSONB for flexibility)
    ecosystem_metadata JSONB NOT NULL DEFAULT '{}',
    -- npm example: {
    --   "engines": {"node": ">=18"},
    --   "peerDependencies": {"react": "^18.0.0"},
    --   "funding": {"url": "https://opencollective.com/..."},
    --   "deprecated": false,
    --   "dist_tags": {"latest": "16.2.0", "next": "17.0.0-rc.1"},
    --   "maintainers": [{"name": "angular", "email": "..."}],
    --   "scripts": {"postinstall": null}
    -- }
    -- maven example: {
    --   "groupId": "org.apache.commons",
    --   "artifactId": "commons-lang3",
    --   "classifier": null,
    --   "packaging": "jar",
    --   "parent": {"groupId": "org.apache", "artifactId": "apache", "version": "31"},
    --   "exclusions": []
    -- }
    -- cargo example: {
    --   "edition": "2021",
    --   "features": {"default": ["std"], "std": [], "serde": ["dep:serde"]},
    --   "build_dependencies": ["cc"],
    --   "rust_version": "1.70.0"
    -- }

    -- Supply chain signals (JSONB for evolving threat intelligence)
    supply_chain_signals JSONB NOT NULL DEFAULT '{}',
    -- Example: {
    --   "maintainer_count": 3,
    --   "last_publish_date": "2026-03-15",
    --   "publish_frequency_days": 14,
    --   "has_postinstall_script": false,
    --   "network_calls_in_install": false,
    --   "typosquat_similarity_score": 0.0,
    --   "anomaly_flags": []
    -- }

    published_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (ecosystem, namespace, name, version)
);

CREATE INDEX idx_component_purl ON component(purl);
CREATE INDEX idx_component_cpe ON component(cpe);
CREATE INDEX idx_component_ecosystem ON component(ecosystem, name);
CREATE INDEX idx_component_metadata ON component USING gin(ecosystem_metadata);
CREATE INDEX idx_component_signals ON component USING gin(supply_chain_signals);
```

### Project Dependencies

```sql
CREATE TABLE project_dependency (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    component_id    UUID NOT NULL REFERENCES component(id),
    scan_id         UUID NOT NULL REFERENCES scan(id),
    is_direct       BOOLEAN NOT NULL DEFAULT false,
    depth           INTEGER,
    scope           TEXT,          -- 'runtime', 'dev', 'test', 'build', 'optional'

    -- Dependency tree context (JSONB for variable depth)
    dependency_path JSONB,
    -- Example: ["pkg:npm/express@4.18.2", "pkg:npm/body-parser@1.20.2", "pkg:npm/qs@6.11.0"]
    -- Records the full path from root to this dependency in the tree

    -- Ecosystem-specific dependency metadata
    dep_metadata    JSONB NOT NULL DEFAULT '{}',
    -- npm example: {"peer": false, "optional": false, "bundled": false}
    -- maven example: {"scope": "compile", "exclusions": ["org.slf4j:*"]}
    -- cargo example: {"features": ["serde"], "optional": true}

    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    removed_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, component_id, scan_id)
);

CREATE INDEX idx_pd_project ON project_dependency(project_id);
CREATE INDEX idx_pd_component ON project_dependency(component_id);
CREATE INDEX idx_pd_direct ON project_dependency(project_id) WHERE is_direct = true;
```

---

## Vulnerability Management

### Vulnerabilities

```sql
CREATE TABLE vulnerability (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source          TEXT NOT NULL,
    source_id       TEXT NOT NULL,

    -- Relational core (fast filtering)
    title           TEXT,
    cvss_v3_score   NUMERIC(3,1),
    cvss_v3_vector  TEXT,
    cvss_severity   TEXT,
    in_kev          BOOLEAN NOT NULL DEFAULT false,
    kev_due_date    DATE,
    latest_epss     NUMERIC(6,5),
    latest_epss_percentile NUMERIC(6,5),
    patch_available BOOLEAN,

    -- Full vulnerability data (JSONB for source fidelity)
    osv_data        JSONB,
    -- Stores the complete OSV record as-received, preserving all fields:
    -- {
    --   "id": "GHSA-xxxx-yyyy-zzzz",
    --   "modified": "2026-03-15T10:00:00Z",
    --   "aliases": ["CVE-2026-1234"],
    --   "summary": "...",
    --   "details": "...",
    --   "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/..."}],
    --   "affected": [{
    --     "package": {"ecosystem": "npm", "name": "express"},
    --     "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": "4.18.3"}]}],
    --     "versions": ["4.17.0", "4.17.1", "4.18.0", "4.18.1", "4.18.2"],
    --     "ecosystem_specific": {"severity": "HIGH"},
    --     "database_specific": {"last_known_affected_version_range": "<= 4.18.2"}
    --   }],
    --   "references": [{"type": "ADVISORY", "url": "..."}],
    --   "credits": [{"name": "...", "type": "FINDER"}]
    -- }

    -- Aliases stored as array for fast lookup
    aliases         TEXT[] NOT NULL DEFAULT '{}',

    -- EPSS history (JSONB array for trend analysis)
    epss_history    JSONB NOT NULL DEFAULT '[]',
    -- Example: [
    --   {"date": "2026-05-10", "score": 0.00234, "percentile": 0.56},
    --   {"date": "2026-05-11", "score": 0.00567, "percentile": 0.72}
    -- ]

    -- Affected version ranges (JSONB for multi-ecosystem)
    affected_ranges JSONB NOT NULL DEFAULT '[]',
    -- Example: [{
    --   "ecosystem": "npm", "name": "express",
    --   "introduced": "4.0.0", "fixed": "4.18.3",
    --   "purl_type": "npm"
    -- }]

    published_at    TIMESTAMPTZ,
    modified_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, source_id)
);

CREATE INDEX idx_vuln_source_id ON vulnerability(source_id);
CREATE INDEX idx_vuln_severity ON vulnerability(cvss_severity);
CREATE INDEX idx_vuln_kev ON vulnerability(in_kev) WHERE in_kev = true;
CREATE INDEX idx_vuln_epss ON vulnerability(latest_epss DESC);
CREATE INDEX idx_vuln_aliases ON vulnerability USING gin(aliases);
CREATE INDEX idx_vuln_affected ON vulnerability USING gin(affected_ranges);
CREATE INDEX idx_vuln_osv ON vulnerability USING gin(osv_data);
```

---

## Findings and Triage

```sql
CREATE TABLE finding (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    component_id    UUID NOT NULL REFERENCES component(id),
    vulnerability_id UUID NOT NULL REFERENCES vulnerability(id),
    scan_id         UUID NOT NULL REFERENCES scan(id),

    -- Relational core (fast filtering and sorting)
    risk_score      NUMERIC(5,2),
    cvss_score      NUMERIC(3,1),
    epss_score      NUMERIC(6,5),
    in_kev          BOOLEAN NOT NULL DEFAULT false,
    reachability    TEXT DEFAULT 'UNKNOWN',
    status          TEXT NOT NULL DEFAULT 'OPEN',
    suppressed      BOOLEAN NOT NULL DEFAULT false,
    fix_available   BOOLEAN,
    fix_version     TEXT,

    -- Rich context (JSONB for variable-structure data)
    reachability_analysis JSONB NOT NULL DEFAULT '{}',
    -- Example: {
    --   "reachable": true,
    --   "confidence": 0.87,
    --   "analysis_method": "llm_call_graph",
    --   "call_chain": [
    --     {"file": "src/server.ts", "line": 42, "function": "handleRequest", "type": "entry_point"},
    --     {"file": "node_modules/express/lib/router/index.js", "line": 144, "function": "process_params"},
    --     {"file": "node_modules/qs/lib/parse.js", "line": 23, "function": "parse", "vulnerable": true}
    --   ],
    --   "entry_points_checked": 12,
    --   "vulnerable_functions": ["qs.parse", "qs.stringify"],
    --   "analysis_duration_ms": 3400
    -- }

    triage_context  JSONB NOT NULL DEFAULT '{}',
    -- Example: {
    --   "triaged_by": "user-uuid",
    --   "triaged_at": "2026-05-11T10:00:00Z",
    --   "reason": "Not exploitable in our configuration",
    --   "justification": "VEX:not_affected",
    --   "expiry_date": "2026-08-11",
    --   "comments": [
    --     {"user": "...", "text": "Confirmed with security team", "at": "2026-05-11T10:05:00Z"}
    --   ]
    -- }

    fix_context     JSONB NOT NULL DEFAULT '{}',
    -- Example: {
    --   "fix_pr_url": "https://github.com/org/repo/pull/123",
    --   "fix_pr_status": "merged",
    --   "fix_type": "version_bump",  -- or "code_change", "configuration"
    --   "breaking_changes": false,
    --   "ai_fix_confidence": 0.92,
    --   "changelog_summary": "Fixed prototype pollution in qs.parse()"
    -- }

    risk_factors    JSONB NOT NULL DEFAULT '{}',
    -- Example: {
    --   "cvss": {"score": 9.8, "weight": 0.3, "contribution": 2.94},
    --   "epss": {"score": 0.67, "weight": 0.3, "contribution": 20.1},
    --   "kev": {"in_kev": true, "weight": 0.2, "contribution": 20.0},
    --   "reachability": {"reachable": true, "weight": 0.2, "contribution": 20.0},
    --   "total": 63.04
    -- }

    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, component_id, vulnerability_id, scan_id)
);

CREATE INDEX idx_finding_project ON finding(project_id);
CREATE INDEX idx_finding_status ON finding(project_id, status);
CREATE INDEX idx_finding_risk ON finding(project_id, risk_score DESC);
CREATE INDEX idx_finding_open ON finding(project_id) WHERE status = 'OPEN';
CREATE INDEX idx_finding_reachability ON finding USING gin(reachability_analysis);
```

---

## Scanning and SBOMs

```sql
CREATE TABLE scan (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    scan_type       TEXT NOT NULL,
    trigger         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'PENDING',
    branch          TEXT,
    commit_sha      TEXT,

    -- Scan configuration and results (JSONB for variable structure)
    config          JSONB NOT NULL DEFAULT '{}',
    -- Example: {
    --   "ecosystems": ["npm", "pypi"],
    --   "include_dev": false,
    --   "reachability_enabled": true,
    --   "policy_ids": ["uuid1", "uuid2"],
    --   "ignore_paths": ["test/", "vendor/"]
    -- }

    results         JSONB NOT NULL DEFAULT '{}',
    -- Example: {
    --   "total_components": 342,
    --   "direct_components": 45,
    --   "total_vulnerabilities": 23,
    --   "by_severity": {"CRITICAL": 2, "HIGH": 5, "MEDIUM": 10, "LOW": 6},
    --   "by_ecosystem": {"npm": 18, "pypi": 5},
    --   "new_findings": 3,
    --   "resolved_findings": 1,
    --   "gate_result": "FAIL",
    --   "gate_violations": [{"policy": "...", "reason": "..."}],
    --   "sbom_generated": true,
    --   "duration_ms": 45000
    -- }

    pr_context      JSONB,
    -- Example: {"pr_number": 123, "pr_url": "...", "pr_author": "...", "base_branch": "main"}

    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_scan_project ON scan(project_id, created_at DESC);
CREATE INDEX idx_scan_status ON scan(status);
CREATE INDEX idx_scan_results ON scan USING gin(results);
```

```sql
CREATE TABLE sbom (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    scan_id         UUID REFERENCES scan(id),
    format          TEXT NOT NULL,
    spec_version    TEXT NOT NULL,
    component_count INTEGER NOT NULL,
    content_hash    TEXT NOT NULL,
    storage_url     TEXT,          -- S3/GCS for full document

    -- SBOM metadata (JSONB for format-specific fields)
    sbom_metadata   JSONB NOT NULL DEFAULT '{}',
    -- CycloneDX example: {
    --   "serialNumber": "urn:uuid:...",
    --   "version": 1,
    --   "tools": [{"vendor": "dependency-auditor", "name": "sbom-gen", "version": "1.0.0"}],
    --   "component_types": {"library": 290, "framework": 12, "application": 1}
    -- }
    -- SPDX example: {
    --   "documentNamespace": "https://spdx.org/spdxdocs/...",
    --   "spdxVersion": "SPDX-2.3",
    --   "dataLicense": "CC0-1.0",
    --   "creator": ["Tool: dependency-auditor-1.0.0"]
    -- }

    generated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_sbom_project ON sbom(project_id, generated_at DESC);
```

---

## Policy Engine

```sql
CREATE TABLE policy (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            TEXT NOT NULL,
    description     TEXT,
    severity        TEXT NOT NULL DEFAULT 'ERROR',
    active          BOOLEAN NOT NULL DEFAULT true,

    -- Policy definition (JSONB for complex rule trees)
    rules           JSONB NOT NULL,
    -- Example: {
    --   "natural_language": "Block any critical CVE with EPSS > 0.5 or in CISA KEV, unless triaged as not_affected",
    --   "logic": "AND",
    --   "conditions": [
    --     {"OR": [
    --       {"AND": [
    --         {"field": "cvss_severity", "op": "eq", "value": "CRITICAL"},
    --         {"field": "epss_score", "op": "gt", "value": 0.5}
    --       ]},
    --       {"field": "in_kev", "op": "eq", "value": true}
    --     ]},
    --     {"field": "status", "op": "not_in", "value": ["NOT_AFFECTED", "FALSE_POSITIVE"]}
    --   ],
    --   "action": "BLOCK",
    --   "notification": {"channels": ["slack"], "message_template": "..."}
    -- }

    -- License rules (JSONB for flexible license policy)
    license_rules   JSONB NOT NULL DEFAULT '{}',
    -- Example: {
    --   "blocked": ["GPL-3.0-only", "AGPL-3.0-or-later"],
    --   "warned": ["LGPL-3.0-only", "MPL-2.0"],
    --   "allowed": ["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"]
    -- }

    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_policy_org ON policy(organization_id);
CREATE INDEX idx_policy_active ON policy(organization_id) WHERE active = true;
```

---

## Users and Audit Log

```sql
CREATE TABLE app_user (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    organization_id UUID NOT NULL REFERENCES organization(id),
    role            TEXT NOT NULL DEFAULT 'VIEWER',
    auth_config     JSONB NOT NULL DEFAULT '{}',
    -- Example: {"provider": "github", "provider_id": "12345", "avatar_url": "..."}
    preferences     JSONB NOT NULL DEFAULT '{}',
    -- Example: {"notifications": {"email": true, "slack": false}, "default_view": "risk_score"}
    last_login_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID REFERENCES app_user(id),
    action          TEXT NOT NULL,  -- 'finding.triaged', 'policy.created', 'scan.initiated'
    resource_type   TEXT NOT NULL,  -- 'finding', 'policy', 'project', 'scan'
    resource_id     UUID NOT NULL,
    changes         JSONB NOT NULL, -- {"status": {"old": "OPEN", "new": "NOT_AFFECTED"}}
    metadata        JSONB NOT NULL DEFAULT '{}',  -- IP, user agent, etc.
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_resource ON audit_log(resource_type, resource_id);
CREATE INDEX idx_audit_user ON audit_log(user_id, created_at DESC);
CREATE INDEX idx_audit_action ON audit_log(action, created_at DESC);
```

---

## Example JSONB Queries

### Find Components with Suspicious Supply Chain Signals

```sql
SELECT c.purl, c.name, c.version, c.supply_chain_signals
FROM component c
WHERE c.supply_chain_signals @> '{"has_postinstall_script": true}'
   OR c.supply_chain_signals @> '{"network_calls_in_install": true}'
   OR (c.supply_chain_signals->>'maintainer_count')::int <= 1;
```

### Find Vulnerabilities Affecting a Specific npm Version Range

```sql
SELECT v.source_id, v.title, v.cvss_v3_score
FROM vulnerability v
WHERE v.affected_ranges @> '[{"ecosystem": "npm", "name": "express"}]'::jsonb
  AND v.cvss_v3_score >= 7.0;
```

### Find Findings with Reachable Call Chains Through a Specific Function

```sql
SELECT f.id, f.risk_score, f.reachability_analysis
FROM finding f
WHERE f.reachability = 'REACHABLE'
  AND f.reachability_analysis->'call_chain' @> '[{"vulnerable": true}]'::jsonb
  AND f.status = 'OPEN';
```

---

## Table Count Summary

| Category | Tables | Notes |
|----------|--------|-------|
| Organization & Projects | 2 | Core tenancy with JSONB settings |
| Components & Dependencies | 2 | Component with ecosystem JSONB + dependency mapping |
| Vulnerabilities | 1 | Single table with JSONB for OSV data, affected ranges, EPSS history |
| Findings | 1 | Finding with JSONB for reachability, triage, fix context |
| Scanning & SBOMs | 2 | Scan results + SBOM metadata in JSONB |
| Policy | 1 | Rules and license policy in JSONB |
| Users & Audit | 2 | User preferences + audit log in JSONB |
| **Total** | **11** | 6 fewer than fully normalised (Model 1) |

---

## Key Design Decisions

1. **Relational for query predicates, JSONB for rich context**: Every column that appears in a WHERE, ORDER BY, or JOIN is relational (`cvss_score`, `status`, `reachability`, `in_kev`). Everything else is JSONB. This means the query planner uses standard B-tree indexes for filtering and sorting, while JSONB handles the unbounded detail data.

2. **Full OSV record preservation**: The `osv_data` JSONB column stores the complete OSV record as received from the upstream database. This enables lossless round-tripping: if the OSV schema adds new fields (as it has with `upstream` in 2025), those fields are automatically preserved without a migration.

3. **Ecosystem metadata is not normalised**: Rather than creating `npm_component_metadata`, `maven_component_metadata`, `cargo_component_metadata` tables, all ecosystem-specific data lives in `ecosystem_metadata` JSONB. When a new ecosystem is added (e.g., Swift Package Manager), no schema change is needed -- just a new set of keys in the JSONB.

4. **Affected ranges in JSONB instead of a separate table**: Model 1 has a dedicated `vulnerable_software` table. Here, affected ranges are stored as a JSONB array on the vulnerability itself. This reduces JOINs for the common query "is component X affected by vulnerability Y?" -- it becomes a JSONB containment check rather than a JOIN + range comparison.

5. **Supply chain signals as structured JSONB**: The `supply_chain_signals` column on components captures behavioral anomaly indicators that the AI engine produces. These signals evolve as detection heuristics improve, so JSONB avoids constant migrations for new signal types.

6. **Policy rules as JSONB rule trees**: The policy engine stores complex boolean logic trees in JSONB rather than as rows in condition tables. This supports nested AND/OR logic, natural-language descriptions alongside compiled rules, and embedded notification configuration -- all in a single JSONB document per policy.

7. **Audit log with JSONB changes**: The `audit_log` table uses a JSONB `changes` column to store old/new values for any modified field. This avoids needing separate audit tables per entity and handles any field type (strings, numbers, arrays, nested objects) uniformly.

8. **11 tables vs 17**: The JSONB approach consolidates six tables from Model 1 (vulnerability_alias, vulnerable_software, epss_score, policy_condition, license_policy, finding_comment) into JSONB columns on their parent tables. The resulting schema is simpler to deploy, migrate, and reason about for a small team building an MVP.
