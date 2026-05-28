# Data Model Suggestion 1: Entity-Centric Normalized Relational

> Project: Dependency Security Auditor · Created: 2026-05-11

## Philosophy

The Entity-Centric Normalized Relational model treats every distinct concept in the SCA domain as its own table with strict foreign key enforcement. This approach mirrors how mature platforms like OWASP Dependency-Track structure their data: separate tables for projects, components, vulnerabilities, findings, policies, and SBOMs, connected through well-defined relationships. Every entity has a single authoritative location, and data integrity is enforced at the database level.

This philosophy prioritises correctness and queryability over write performance. Complex cross-entity queries -- "show me all projects affected by CVEs with EPSS > 0.5 that have no fix available" -- resolve naturally through JOIN operations without denormalisation. The schema aligns closely with industry data standards: Package URL (PURL, ECMA-427) for component identity, OSV schema for vulnerability structure, and CycloneDX/SPDX concepts for SBOM representation.

The trade-off is schema rigidity. Adding a new ecosystem-specific field (e.g., Cargo's `features` flag or npm's `funding` metadata) requires a migration. Multi-ecosystem flexibility is handled through optional nullable columns or dedicated extension tables rather than schemaless storage.

**Best for:** Teams building a compliance-oriented SCA platform where data integrity, audit readiness, and complex cross-entity reporting are paramount.

**Trade-offs:**
- (+) Strong referential integrity prevents orphaned records and inconsistent state
- (+) Standard SQL queries for all reporting; no custom query languages needed
- (+) Natural fit for regulatory compliance (EU CRA, NIST SSDF) where every data point must be traceable
- (+) Aligns directly with Dependency-Track's proven data model patterns
- (-) Schema migrations required for new ecosystems or field additions
- (-) High table count increases JOINs for common queries
- (-) Junction tables (component-vulnerability, project-policy) add write overhead
- (-) Less flexible for rapidly evolving multi-ecosystem metadata

---

## Standards Alignment

| Standard | How It's Used |
|----------|---------------|
| PURL (ECMA-427) | Component identity: `purl` column is the canonical identifier for every component |
| CPE (NIST) | Secondary component identity for OS-level and hardware packages via `cpe` column |
| OSV Schema | Vulnerability structure: `osv_id`, affected ranges, ecosystem-specific advisory mapping |
| CVE (MITRE) | Primary vulnerability identifier linked through `vulnerability_alias` table |
| CVSS v3.1 (FIRST) | Base/temporal/environmental scores stored as vector string + numeric score |
| EPSS v4 (FIRST) | Daily exploit probability scores stored in `epss_score` table with temporal history |
| CISA KEV | Boolean `in_kev` flag + `kev_due_date` on vulnerability records |
| CycloneDX 1.5 | SBOM export format; `sbom` table stores generated BOMs with format metadata |
| SPDX 2.3 (ISO 5962) | Alternative SBOM format; same `sbom` table with format discriminator |
| SLSA v1.1 | Provenance attestations stored in `component_attestation` table |

---

## Entity Management

### Organizations and Projects

```sql
CREATE TABLE organization (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL UNIQUE,
    settings        JSONB NOT NULL DEFAULT '{}',  -- org-wide policy defaults
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE project (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL,
    description     TEXT,
    vcs_provider    TEXT,          -- 'github', 'gitlab', 'bitbucket'
    vcs_repo_url    TEXT,          -- https://github.com/org/repo
    default_branch  TEXT DEFAULT 'main',
    last_scan_at    TIMESTAMPTZ,
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, slug)
);

CREATE INDEX idx_project_org ON project(organization_id);
CREATE INDEX idx_project_last_scan ON project(last_scan_at);
```

### Components

```sql
CREATE TABLE component (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    purl            TEXT,          -- pkg:npm/%40angular/core@16.2.0
    cpe             TEXT,          -- cpe:2.3:a:angular:angular:16.2.0:*:*:*:*:*:*:*
    ecosystem       TEXT NOT NULL, -- 'npm', 'pypi', 'maven', 'cargo', 'go', 'nuget', 'rubygems'
    namespace       TEXT,          -- '@angular' for npm, 'org.apache' for maven
    name            TEXT NOT NULL, -- 'core', 'requests'
    version         TEXT NOT NULL,
    license_id      TEXT,          -- SPDX license expression: 'MIT', 'Apache-2.0'
    description     TEXT,
    homepage_url    TEXT,
    repository_url  TEXT,
    author          TEXT,
    hash_sha256     TEXT,          -- package integrity hash
    hash_sha1       TEXT,
    hash_md5        TEXT,
    published_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (ecosystem, namespace, name, version)
);

CREATE INDEX idx_component_purl ON component(purl);
CREATE INDEX idx_component_cpe ON component(cpe);
CREATE INDEX idx_component_ecosystem_name ON component(ecosystem, name);
CREATE INDEX idx_component_name_trgm ON component USING gin (name gin_trgm_ops);
```

### Project-Component Relationship (Dependency Graph)

```sql
CREATE TABLE project_component (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    component_id    UUID NOT NULL REFERENCES component(id),
    scan_id         UUID NOT NULL REFERENCES scan(id),
    is_direct       BOOLEAN NOT NULL DEFAULT false,  -- direct vs transitive
    depth           INTEGER,       -- dependency tree depth (0 = direct)
    scope           TEXT,          -- 'runtime', 'dev', 'test', 'build', 'optional'
    parent_component_id UUID REFERENCES component(id),  -- parent in dep tree
    introduced_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    removed_at      TIMESTAMPTZ,   -- NULL = still present
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, component_id, scan_id)
);

CREATE INDEX idx_pc_project ON project_component(project_id);
CREATE INDEX idx_pc_component ON project_component(component_id);
CREATE INDEX idx_pc_scan ON project_component(scan_id);
CREATE INDEX idx_pc_direct ON project_component(project_id, is_direct) WHERE is_direct = true;
```

---

## Vulnerability Management

### Vulnerabilities

```sql
CREATE TABLE vulnerability (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source          TEXT NOT NULL,  -- 'NVD', 'OSV', 'GHSA', 'SNYK'
    source_id       TEXT NOT NULL,  -- 'CVE-2024-1234', 'GHSA-xxxx', 'SNYK-JS-...'
    title           TEXT,
    description     TEXT,
    published_at    TIMESTAMPTZ,
    modified_at     TIMESTAMPTZ,
    withdrawn_at    TIMESTAMPTZ,   -- if advisory was withdrawn

    -- CVSS v3.1 scoring
    cvss_v3_vector  TEXT,          -- 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
    cvss_v3_score   NUMERIC(3,1),  -- 0.0 - 10.0
    cvss_severity   TEXT,          -- 'NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'

    -- CISA KEV
    in_kev          BOOLEAN NOT NULL DEFAULT false,
    kev_date_added  DATE,
    kev_due_date    DATE,
    kev_ransomware  BOOLEAN,

    -- References
    references      JSONB NOT NULL DEFAULT '[]',
    -- Example: [{"url": "https://...", "type": "ADVISORY"}, {"url": "https://...", "type": "FIX"}]

    -- Patch information
    patch_available BOOLEAN,
    patch_url       TEXT,

    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source, source_id)
);

CREATE INDEX idx_vuln_source_id ON vulnerability(source_id);
CREATE INDEX idx_vuln_severity ON vulnerability(cvss_severity);
CREATE INDEX idx_vuln_kev ON vulnerability(in_kev) WHERE in_kev = true;
CREATE INDEX idx_vuln_published ON vulnerability(published_at);
```

### Vulnerability Aliases (Cross-Reference)

```sql
-- Maps equivalent vulnerability IDs across databases
-- e.g., CVE-2024-1234 = GHSA-xxxx-yyyy = RUSTSEC-2024-0001
CREATE TABLE vulnerability_alias (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vulnerability_id UUID NOT NULL REFERENCES vulnerability(id) ON DELETE CASCADE,
    alias_source    TEXT NOT NULL,  -- 'CVE', 'GHSA', 'OSV', 'RUSTSEC', 'PYSEC'
    alias_id        TEXT NOT NULL,  -- 'CVE-2024-1234'
    UNIQUE (alias_source, alias_id)
);

CREATE INDEX idx_valias_vuln ON vulnerability_alias(vulnerability_id);
CREATE INDEX idx_valias_lookup ON vulnerability_alias(alias_id);
```

### Affected Version Ranges

```sql
CREATE TABLE vulnerable_software (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vulnerability_id UUID NOT NULL REFERENCES vulnerability(id) ON DELETE CASCADE,
    ecosystem       TEXT NOT NULL,
    namespace       TEXT,
    name            TEXT NOT NULL,
    purl_type       TEXT,          -- 'npm', 'pypi', 'maven'
    cpe             TEXT,

    -- Version range (vers format)
    version_start_incl TEXT,
    version_start_excl TEXT,
    version_end_incl   TEXT,
    version_end_excl   TEXT,
    fixed_version      TEXT,       -- version that fixes the vulnerability

    source          TEXT NOT NULL,  -- which advisory DB reported this range
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_vs_vuln ON vulnerable_software(vulnerability_id);
CREATE INDEX idx_vs_lookup ON vulnerable_software(ecosystem, name);
```

### EPSS Scores (Temporal)

```sql
CREATE TABLE epss_score (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    cve_id          TEXT NOT NULL,  -- 'CVE-2024-1234'
    score           NUMERIC(6,5) NOT NULL,  -- 0.00000 - 1.00000
    percentile      NUMERIC(6,5) NOT NULL,  -- 0.00000 - 1.00000
    score_date      DATE NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (cve_id, score_date)
);

CREATE INDEX idx_epss_cve ON epss_score(cve_id);
CREATE INDEX idx_epss_date ON epss_score(score_date);
CREATE INDEX idx_epss_high ON epss_score(score) WHERE score > 0.1;
```

---

## Findings and Triage

### Findings (Component + Vulnerability Intersection)

```sql
CREATE TABLE finding (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    component_id    UUID NOT NULL REFERENCES component(id),
    vulnerability_id UUID NOT NULL REFERENCES vulnerability(id),
    scan_id         UUID NOT NULL REFERENCES scan(id),

    -- Composite risk score
    risk_score      NUMERIC(5,2),  -- 0-100 composite score
    cvss_score      NUMERIC(3,1),
    epss_score      NUMERIC(6,5),
    in_kev          BOOLEAN NOT NULL DEFAULT false,

    -- Reachability analysis
    reachability    TEXT DEFAULT 'UNKNOWN',  -- 'REACHABLE', 'UNREACHABLE', 'UNKNOWN'
    call_chain      JSONB,         -- call path from entry point to vulnerable function
    -- Example: [{"file": "src/app.ts", "line": 42, "function": "handleRequest"}, ...]

    -- Triage state
    status          TEXT NOT NULL DEFAULT 'OPEN',
    -- 'OPEN', 'CONFIRMED', 'FALSE_POSITIVE', 'NOT_AFFECTED', 'IN_PROGRESS', 'RESOLVED'
    suppressed      BOOLEAN NOT NULL DEFAULT false,
    suppression_reason TEXT,

    -- Fix information
    fix_available   BOOLEAN,
    fix_version     TEXT,
    fix_pr_url      TEXT,          -- URL of auto-generated fix PR

    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at     TIMESTAMPTZ,
    triaged_by      UUID REFERENCES app_user(id),
    triaged_at      TIMESTAMPTZ,

    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, component_id, vulnerability_id, scan_id)
);

CREATE INDEX idx_finding_project ON finding(project_id);
CREATE INDEX idx_finding_status ON finding(project_id, status);
CREATE INDEX idx_finding_risk ON finding(project_id, risk_score DESC);
CREATE INDEX idx_finding_open ON finding(project_id, status) WHERE status = 'OPEN';
CREATE INDEX idx_finding_kev ON finding(in_kev) WHERE in_kev = true;
```

### Finding Comments / Audit Trail

```sql
CREATE TABLE finding_comment (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id      UUID NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    user_id         UUID REFERENCES app_user(id),
    comment_type    TEXT NOT NULL DEFAULT 'NOTE',  -- 'NOTE', 'STATUS_CHANGE', 'TRIAGE_DECISION'
    content         TEXT NOT NULL,
    previous_status TEXT,
    new_status      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_fcomment_finding ON finding_comment(finding_id);
```

---

## Scanning

```sql
CREATE TABLE scan (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    scan_type       TEXT NOT NULL,  -- 'DEPENDENCY', 'CONTAINER', 'IaC', 'FULL'
    trigger         TEXT NOT NULL,  -- 'PR', 'PUSH', 'SCHEDULED', 'MANUAL', 'CI_CD'
    status          TEXT NOT NULL DEFAULT 'PENDING',
    -- 'PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED'
    branch          TEXT,
    commit_sha      TEXT,
    pr_number       INTEGER,
    pr_url          TEXT,

    -- Results summary
    total_components    INTEGER,
    total_vulnerabilities INTEGER,
    critical_count  INTEGER,
    high_count      INTEGER,
    medium_count    INTEGER,
    low_count       INTEGER,
    info_count      INTEGER,

    -- Gate result
    gate_passed     BOOLEAN,
    gate_policy_id  UUID REFERENCES policy(id),

    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    duration_ms     INTEGER,
    error_message   TEXT,

    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_scan_project ON scan(project_id);
CREATE INDEX idx_scan_project_date ON scan(project_id, created_at DESC);
CREATE INDEX idx_scan_status ON scan(status);
```

---

## SBOMs

```sql
CREATE TABLE sbom (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    scan_id         UUID REFERENCES scan(id),
    format          TEXT NOT NULL,  -- 'CYCLONEDX_1_5', 'SPDX_2_3'
    spec_version    TEXT NOT NULL,  -- '1.5', '2.3'
    serial_number   TEXT,          -- CycloneDX serial number / SPDX document namespace
    content_hash    TEXT NOT NULL,  -- SHA-256 of the SBOM content
    component_count INTEGER NOT NULL,
    storage_url     TEXT,          -- S3/GCS URL for the full SBOM document
    generated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_sbom_project ON sbom(project_id);
CREATE INDEX idx_sbom_scan ON sbom(scan_id);
```

---

## Policy Engine

```sql
CREATE TABLE policy (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            TEXT NOT NULL,
    description     TEXT,
    natural_language_rule TEXT,     -- "Block any dependency with critical CVE and EPSS > 0.5"
    compiled_rule   JSONB NOT NULL, -- machine-readable policy rules
    -- Example: {"conditions": [{"field": "cvss_score", "op": ">=", "value": 9.0},
    --           {"field": "epss_score", "op": ">", "value": 0.5}], "action": "BLOCK"}
    severity        TEXT NOT NULL DEFAULT 'ERROR',  -- 'ERROR', 'WARNING', 'INFO'
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE policy_condition (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id       UUID NOT NULL REFERENCES policy(id) ON DELETE CASCADE,
    condition_type  TEXT NOT NULL,
    -- 'MAX_CVSS', 'MAX_EPSS', 'BLOCKED_LICENSE', 'BLOCKED_PACKAGE',
    -- 'MAX_CVE_AGE_DAYS', 'REQUIRE_REACHABILITY', 'KEV_BLOCK'
    operator        TEXT NOT NULL,  -- 'EQ', 'GT', 'GTE', 'LT', 'LTE', 'IN', 'NOT_IN', 'CONTAINS'
    value           TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE license_policy (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    license_spdx    TEXT NOT NULL,  -- 'GPL-3.0-only', 'AGPL-3.0-or-later'
    action          TEXT NOT NULL,  -- 'ALLOW', 'WARN', 'BLOCK'
    reason          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, license_spdx)
);

CREATE INDEX idx_policy_org ON policy(organization_id);
CREATE INDEX idx_lp_org ON license_policy(organization_id);
```

---

## Users and Access Control

```sql
CREATE TABLE app_user (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    avatar_url      TEXT,
    auth_provider   TEXT NOT NULL,  -- 'github', 'gitlab', 'oidc', 'local'
    auth_provider_id TEXT,
    role            TEXT NOT NULL DEFAULT 'VIEWER',  -- 'ADMIN', 'MANAGER', 'DEVELOPER', 'VIEWER'
    organization_id UUID NOT NULL REFERENCES organization(id),
    last_login_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_user_org ON app_user(organization_id);
CREATE INDEX idx_user_email ON app_user(email);
```

---

## Supply Chain Provenance

```sql
CREATE TABLE component_attestation (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    component_id    UUID NOT NULL REFERENCES component(id),
    attestation_type TEXT NOT NULL, -- 'SLSA', 'SIGSTORE', 'IN_TOTO'
    slsa_level      INTEGER,       -- 0-3 for SLSA attestations
    build_type      TEXT,          -- 'https://github.com/actions/runner'
    builder_id      TEXT,
    source_repo     TEXT,
    source_ref      TEXT,
    signature       TEXT,          -- base64-encoded signature
    payload         JSONB,         -- full attestation payload
    verified        BOOLEAN NOT NULL DEFAULT false,
    verified_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_attest_component ON component_attestation(component_id);
```

---

## Table Count Summary

| Category | Tables | Notes |
|----------|--------|-------|
| Organization & Projects | 2 | Core tenancy and project containers |
| Components & Dependencies | 2 | Component registry + project-component mapping |
| Vulnerabilities | 4 | Vulnerability records, aliases, affected ranges, EPSS history |
| Findings & Triage | 2 | Finding records + comment/audit trail |
| Scanning | 1 | Scan execution tracking |
| SBOMs | 1 | Generated SBOM records |
| Policy Engine | 3 | Policies, conditions, and license rules |
| Users & Access | 1 | User accounts with RBAC |
| Supply Chain | 1 | Provenance attestations |
| **Total** | **17** | |

---

## Key Design Decisions

1. **PURL as canonical component identifier**: The `purl` column follows ECMA-427 and is the primary lookup key for component matching against vulnerability databases. CPE is retained as a secondary identifier for OS-level packages where PURL coverage is incomplete.

2. **Separate `vulnerability` and `finding` tables**: A vulnerability exists globally (CVE-2024-1234 affects package X). A finding is the intersection of a specific project, component, and vulnerability discovered during a specific scan. This separation enables cross-project impact analysis without duplicating vulnerability data.

3. **EPSS stored temporally**: EPSS scores change daily. The `epss_score` table stores historical values by date, enabling trend analysis ("is this CVE becoming more likely to be exploited?") and point-in-time risk scoring.

4. **Reachability as a finding attribute**: Reachability analysis results are stored on the `finding` row rather than on the vulnerability, because the same CVE may be reachable in one project but unreachable in another depending on which functions are called.

5. **Policy engine uses compiled rules**: Natural-language policy descriptions are stored alongside their compiled JSONB representation. The NL text is for human readability; the compiled rules are what the scan engine evaluates. This allows policy evaluation without an LLM call on every scan.

6. **Vulnerability aliases enable cross-database deduplication**: The same vulnerability may appear as CVE-2024-1234, GHSA-xxxx, RUSTSEC-2024-0001, and PYSEC-2024-0001. The alias table maps all identifiers to a single canonical vulnerability record, preventing duplicate findings.

7. **SBOM content stored externally**: The `sbom` table stores metadata and a `storage_url` pointing to the full SBOM document in object storage (S3/GCS). SBOMs can be multi-megabyte JSON/XML documents that would bloat the relational database.

8. **Composite risk scoring on findings**: The `risk_score` column on findings combines CVSS, EPSS, KEV status, and reachability into a single sortable score. The individual component scores are retained for transparency, but the composite score drives the default remediation priority queue.
