# Data Model Suggestion 4: Graph-Relational Hybrid

> Project: Dependency Security Auditor · Created: 2026-05-11

## Philosophy

The Graph-Relational Hybrid model recognises that the most valuable and differentiating capabilities of an AI-native SCA platform -- reachability analysis, transitive dependency risk propagation, impact blast radius, and supply chain provenance chains -- are fundamentally graph problems. A dependency tree is a directed acyclic graph. A call chain from entry point to vulnerable function is a path through a call graph. Supply chain provenance is a graph of builders, sources, and signatures. Answering "which projects are transitively affected if package X is compromised?" is a graph traversal.

This model uses PostgreSQL as the operational database for CRUD operations (projects, findings, policies, users) but adds a dedicated graph layer for relationship-heavy queries. The graph layer can be implemented two ways: (a) as a property graph in a dedicated graph database like Neo4j, queried with Cypher; or (b) as a PostgreSQL-native graph using `ltree`, recursive CTEs, and adjacency list tables. This document presents the PostgreSQL-native approach for simplicity, with notes on where Neo4j would provide additional performance benefits.

The key insight from research by Deng et al. (2025) is that function call graphs can identify unreachable CVEs, and the SBOM community is moving toward embedding call graphs in SBOMs. A graph-native data model is positioned to store and query these structures natively rather than serialising them into JSON blobs.

**Best for:** Teams whose primary competitive advantage is reachability analysis, dependency graph intelligence, and supply chain risk propagation -- where graph traversal query performance directly drives product quality.

**Trade-offs:**
- (+) Native graph traversal for reachability, blast radius, and impact analysis
- (+) Efficient "N hops from root" queries for transitive dependency chains
- (+) Path queries answer "how does this vulnerability reach my application?"
- (+) Natural representation of supply chain provenance graphs
- (+) Graph algorithms (PageRank, betweenness centrality) can identify critical dependency nodes
- (-) Two query paradigms (SQL + Cypher/recursive CTEs) increase learning curve
- (-) Graph synchronisation with relational tables adds operational complexity
- (-) Recursive CTEs in PostgreSQL can be slow on very deep dependency trees (100+ levels)
- (-) Graph database adds another infrastructure component (if using Neo4j)
- (-) Less mature tooling ecosystem for graph databases vs. relational

---

## Standards Alignment

| Standard | How It's Used |
|----------|---------------|
| PURL (ECMA-427) | Node identity for component nodes in the dependency graph |
| CPE (NIST) | Alternative node identity for OS-level components |
| OSV Schema | Vulnerability nodes linked to affected component nodes |
| CycloneDX 1.5 | `dependencies` array maps directly to graph edges |
| SPDX 2.3 | Relationship types (DEPENDS_ON, CONTAINS, BUILD_TOOL_OF) map to edge types |
| CVSS v3.1 / EPSS v4 | Score attributes on vulnerability nodes for weighted path analysis |
| SLSA v1.1 | Provenance attestation chain modelled as graph edges (BUILT_BY, SOURCED_FROM) |

---

## Relational Layer (Operational CRUD)

### Core Tables

```sql
-- These tables handle standard CRUD operations and serve the web UI/API

CREATE TABLE organization (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL UNIQUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE project (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            TEXT NOT NULL,
    slug            TEXT NOT NULL,
    vcs_provider    TEXT,
    vcs_repo_url    TEXT,
    default_branch  TEXT DEFAULT 'main',
    last_scan_at    TIMESTAMPTZ,
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (organization_id, slug)
);

CREATE TABLE app_user (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    organization_id UUID NOT NULL REFERENCES organization(id),
    role            TEXT NOT NULL DEFAULT 'VIEWER',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE scan (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    scan_type       TEXT NOT NULL,
    trigger         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'PENDING',
    branch          TEXT,
    commit_sha      TEXT,
    total_components INTEGER,
    total_vulnerabilities INTEGER,
    gate_passed     BOOLEAN,
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE policy (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organization(id),
    name            TEXT NOT NULL,
    rules           JSONB NOT NULL,
    active          BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_project_org ON project(organization_id);
CREATE INDEX idx_scan_project ON scan(project_id, created_at DESC);
```

---

## Graph Layer (PostgreSQL-Native)

### Graph Nodes

```sql
-- Universal node table for the dependency/vulnerability/code graph
CREATE TABLE graph_node (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_type       TEXT NOT NULL,
    -- Node types:
    --   'COMPONENT'     - a software package at a specific version
    --   'VULNERABILITY' - a CVE/GHSA/OSV vulnerability
    --   'PROJECT'       - a scanned project (links to relational project table)
    --   'FUNCTION'      - a function/method in a code callgraph
    --   'FILE'          - a source file containing functions
    --   'MAINTAINER'    - a package maintainer (for supply chain analysis)
    --   'REGISTRY'      - a package registry (npm, PyPI, etc.)
    --   'ATTESTATION'   - a SLSA/Sigstore provenance attestation

    -- Identity (varies by node_type)
    external_id     TEXT,          -- PURL, CVE ID, function signature, etc.
    label           TEXT NOT NULL, -- human-readable label

    -- Common attributes
    properties      JSONB NOT NULL DEFAULT '{}',
    -- COMPONENT properties: {"ecosystem": "npm", "name": "express", "version": "4.18.2",
    --   "license": "MIT", "purl": "pkg:npm/express@4.18.2"}
    -- VULNERABILITY properties: {"source": "NVD", "source_id": "CVE-2024-1234",
    --   "cvss_score": 9.8, "epss_score": 0.67, "in_kev": true, "severity": "CRITICAL"}
    -- FUNCTION properties: {"name": "parse", "file": "lib/parse.js", "line": 23,
    --   "class": "QueryParser", "is_entry_point": false, "is_vulnerable": true}
    -- MAINTAINER properties: {"name": "tj", "email": "...", "npm_username": "tj",
    --   "first_publish": "2012-01-01", "package_count": 150}

    -- For ltree-based hierarchical queries
    path            ltree,         -- materialized path for tree queries

    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_gn_type ON graph_node(node_type);
CREATE INDEX idx_gn_external ON graph_node(external_id);
CREATE INDEX idx_gn_label ON graph_node(label);
CREATE INDEX idx_gn_props ON graph_node USING gin(properties);
CREATE INDEX idx_gn_path ON graph_node USING gist(path);
```

### Graph Edges

```sql
-- Universal edge table connecting graph nodes
CREATE TABLE graph_edge (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_id       UUID NOT NULL REFERENCES graph_node(id) ON DELETE CASCADE,
    target_id       UUID NOT NULL REFERENCES graph_node(id) ON DELETE CASCADE,
    edge_type       TEXT NOT NULL,
    -- Edge types:
    --   'DEPENDS_ON'       - component A depends on component B (weight = dependency depth)
    --   'AFFECTS'          - vulnerability V affects component C
    --   'CONTAINS'         - project P contains component C
    --   'CALLS'            - function A calls function B (callgraph)
    --   'DEFINED_IN'       - function F is defined in file/component C
    --   'MAINTAINED_BY'    - component C is maintained by person M
    --   'PUBLISHED_TO'     - component C is published to registry R
    --   'ATTESTED_BY'      - component C has attestation A
    --   'FIXES'            - version V2 fixes vulnerability in V1
    --   'INTRODUCED_BY'    - vulnerability was introduced by component (dep tree path)

    -- Edge context
    properties      JSONB NOT NULL DEFAULT '{}',
    -- DEPENDS_ON: {"scope": "runtime", "depth": 3, "is_direct": false, "optional": false}
    -- AFFECTS: {"introduced": "4.0.0", "fixed": "4.18.3", "reachable": true}
    -- CALLS: {"call_site_line": 42, "call_type": "direct", "confidence": 0.95}
    -- MAINTAINED_BY: {"role": "owner", "since": "2015-01-01"}

    weight          NUMERIC(10,4), -- numeric weight for graph algorithms
    scan_id         UUID REFERENCES scan(id),  -- which scan created this edge
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_ge_source ON graph_edge(source_id);
CREATE INDEX idx_ge_target ON graph_edge(target_id);
CREATE INDEX idx_ge_type ON graph_edge(edge_type);
CREATE INDEX idx_ge_source_type ON graph_edge(source_id, edge_type);
CREATE INDEX idx_ge_target_type ON graph_edge(target_id, edge_type);
CREATE INDEX idx_ge_scan ON graph_edge(scan_id);
CREATE INDEX idx_ge_props ON graph_edge USING gin(properties);

-- Prevent duplicate edges of the same type between same nodes (per scan)
CREATE UNIQUE INDEX idx_ge_unique ON graph_edge(source_id, target_id, edge_type, scan_id);
```

---

## Findings (Relational, Graph-Enriched)

```sql
CREATE TABLE finding (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id      UUID NOT NULL REFERENCES project(id) ON DELETE CASCADE,
    scan_id         UUID NOT NULL REFERENCES scan(id),

    -- Graph node references
    component_node_id    UUID NOT NULL REFERENCES graph_node(id),
    vulnerability_node_id UUID NOT NULL REFERENCES graph_node(id),
    project_node_id      UUID NOT NULL REFERENCES graph_node(id),

    -- Denormalised for fast queries (avoids JOIN to graph_node for common operations)
    component_purl  TEXT NOT NULL,
    vulnerability_id TEXT NOT NULL,    -- CVE-2024-1234
    cvss_score      NUMERIC(3,1),
    epss_score      NUMERIC(6,5),
    in_kev          BOOLEAN NOT NULL DEFAULT false,
    risk_score      NUMERIC(5,2),

    -- Reachability (derived from graph traversal)
    reachability    TEXT DEFAULT 'UNKNOWN',
    reachable_path_count INTEGER DEFAULT 0,  -- number of call paths to vulnerable function
    shortest_path_length INTEGER,            -- shortest call chain length
    reachability_confidence NUMERIC(3,2),    -- 0.00 - 1.00

    -- Triage
    status          TEXT NOT NULL DEFAULT 'OPEN',
    suppressed      BOOLEAN NOT NULL DEFAULT false,
    fix_version     TEXT,

    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_finding_project ON finding(project_id);
CREATE INDEX idx_finding_status ON finding(project_id, status);
CREATE INDEX idx_finding_risk ON finding(project_id, risk_score DESC);
CREATE INDEX idx_finding_comp_node ON finding(component_node_id);
CREATE INDEX idx_finding_vuln_node ON finding(vulnerability_node_id);
```

---

## Example Graph Queries

### Transitive Dependency Chain: How Does Vulnerability Reach My Project?

```sql
-- Find the dependency path from project to vulnerable component
WITH RECURSIVE dep_path AS (
    -- Start from the project node
    SELECT
        ge.source_id,
        ge.target_id,
        gn_target.label AS component_name,
        gn_target.properties->>'version' AS version,
        1 AS depth,
        ARRAY[ge.source_id, ge.target_id] AS path,
        ARRAY[gn_target.label] AS path_labels
    FROM graph_edge ge
    JOIN graph_node gn_target ON ge.target_id = gn_target.id
    WHERE ge.source_id = '<project-node-uuid>'
      AND ge.edge_type = 'CONTAINS'

    UNION ALL

    -- Traverse DEPENDS_ON edges
    SELECT
        ge.source_id,
        ge.target_id,
        gn_target.label AS component_name,
        gn_target.properties->>'version' AS version,
        dp.depth + 1,
        dp.path || ge.target_id,
        dp.path_labels || gn_target.label
    FROM dep_path dp
    JOIN graph_edge ge ON dp.target_id = ge.source_id
    JOIN graph_node gn_target ON ge.target_id = gn_target.id
    WHERE ge.edge_type = 'DEPENDS_ON'
      AND ge.target_id != ALL(dp.path)  -- prevent cycles
      AND dp.depth < 20                  -- depth limit
)
SELECT path_labels, depth
FROM dep_path
WHERE target_id = '<vulnerable-component-node-uuid>'
ORDER BY depth;
```

### Blast Radius: Which Projects Are Affected If This Package Is Compromised?

```sql
-- Find all projects that transitively depend on a compromised component
WITH RECURSIVE affected AS (
    -- Start from the compromised component
    SELECT
        ge.source_id AS dependent_id,
        ge.edge_type,
        1 AS depth
    FROM graph_edge ge
    WHERE ge.target_id = '<compromised-component-node-uuid>'
      AND ge.edge_type IN ('DEPENDS_ON', 'CONTAINS')

    UNION ALL

    -- Walk up the dependency tree
    SELECT
        ge.source_id,
        ge.edge_type,
        a.depth + 1
    FROM affected a
    JOIN graph_edge ge ON a.dependent_id = ge.target_id
    WHERE ge.edge_type IN ('DEPENDS_ON', 'CONTAINS')
      AND a.depth < 20
)
SELECT DISTINCT
    gn.label AS project_name,
    gn.external_id,
    MIN(a.depth) AS shortest_distance
FROM affected a
JOIN graph_node gn ON a.dependent_id = gn.id
WHERE gn.node_type = 'PROJECT'
GROUP BY gn.id, gn.label, gn.external_id
ORDER BY shortest_distance;
```

### Reachability: Call Graph from Entry Point to Vulnerable Function

```sql
-- Traverse the call graph to determine if a vulnerable function is reachable
WITH RECURSIVE call_trace AS (
    -- Start from entry point functions
    SELECT
        gn.id AS function_id,
        gn.label AS function_name,
        gn.properties->>'file' AS file,
        gn.properties->>'line' AS line,
        1 AS depth,
        ARRAY[gn.id] AS path,
        ARRAY[gn.label] AS call_chain
    FROM graph_node gn
    WHERE gn.node_type = 'FUNCTION'
      AND (gn.properties->>'is_entry_point')::boolean = true
      AND EXISTS (
          SELECT 1 FROM graph_edge ge
          WHERE ge.source_id = gn.id AND ge.edge_type = 'DEFINED_IN'
          AND ge.target_id IN (
              SELECT ge2.target_id FROM graph_edge ge2
              WHERE ge2.source_id = '<project-node-uuid>'
              AND ge2.edge_type = 'CONTAINS'
          )
      )

    UNION ALL

    -- Follow CALLS edges
    SELECT
        ge.target_id,
        gn_callee.label,
        gn_callee.properties->>'file',
        gn_callee.properties->>'line',
        ct.depth + 1,
        ct.path || ge.target_id,
        ct.call_chain || gn_callee.label
    FROM call_trace ct
    JOIN graph_edge ge ON ct.function_id = ge.source_id
    JOIN graph_node gn_callee ON ge.target_id = gn_callee.id
    WHERE ge.edge_type = 'CALLS'
      AND ge.target_id != ALL(ct.path)
      AND ct.depth < 50
)
SELECT
    call_chain,
    depth AS call_depth
FROM call_trace
WHERE function_id IN (
    -- Find nodes marked as vulnerable
    SELECT gn.id FROM graph_node gn
    WHERE gn.node_type = 'FUNCTION'
      AND (gn.properties->>'is_vulnerable')::boolean = true
      AND gn.external_id = '<vulnerable-function-id>'
)
ORDER BY depth
LIMIT 5;  -- return shortest call chains
```

### Supply Chain: Maintainer Overlap Analysis

```sql
-- Find components in my project that share maintainers (supply chain concentration risk)
SELECT
    gn1.label AS package_1,
    gn2.label AS package_2,
    gn_m.label AS shared_maintainer,
    gn_m.properties->>'npm_username' AS maintainer_username
FROM graph_edge ge1
JOIN graph_edge ge2 ON ge1.target_id = ge2.target_id
    AND ge1.source_id < ge2.source_id  -- avoid duplicates
JOIN graph_node gn1 ON ge1.source_id = gn1.id
JOIN graph_node gn2 ON ge2.source_id = gn2.id
JOIN graph_node gn_m ON ge1.target_id = gn_m.id
WHERE ge1.edge_type = 'MAINTAINED_BY'
  AND ge2.edge_type = 'MAINTAINED_BY'
  AND gn_m.node_type = 'MAINTAINER'
  AND gn1.id IN (
      SELECT target_id FROM graph_edge
      WHERE source_id = '<project-node-uuid>'
      AND edge_type IN ('CONTAINS', 'DEPENDS_ON')
  )
  AND gn2.id IN (
      SELECT target_id FROM graph_edge
      WHERE source_id = '<project-node-uuid>'
      AND edge_type IN ('CONTAINS', 'DEPENDS_ON')
  );
```

### Graph Metrics: Critical Dependency Nodes (Betweenness Centrality Approximation)

```sql
-- Identify components that are dependencies of the most other components
-- (high centrality = high-impact if compromised)
SELECT
    gn.label AS component,
    gn.properties->>'version' AS version,
    COUNT(DISTINCT ge_in.source_id) AS dependents_count,
    COUNT(DISTINCT ge_out.target_id) AS dependencies_count
FROM graph_node gn
LEFT JOIN graph_edge ge_in ON gn.id = ge_in.target_id AND ge_in.edge_type = 'DEPENDS_ON'
LEFT JOIN graph_edge ge_out ON gn.id = ge_out.source_id AND ge_out.edge_type = 'DEPENDS_ON'
WHERE gn.node_type = 'COMPONENT'
GROUP BY gn.id, gn.label, gn.properties
ORDER BY dependents_count DESC
LIMIT 20;
```

---

## Neo4j Alternative

For teams willing to operate a separate graph database, the same model maps cleanly to Neo4j with Cypher queries:

```cypher
// Cypher equivalent: blast radius query
MATCH (compromised:Component {purl: 'pkg:npm/lodash@4.17.20'})
      <-[:DEPENDS_ON*1..10]-(dependent)
      <-[:CONTAINS]-(project:Project)
RETURN DISTINCT project.name, min(length(path)) AS distance
ORDER BY distance;

// Cypher equivalent: reachability query
MATCH path = (entry:Function {is_entry_point: true})
              -[:CALLS*1..50]->
              (vuln:Function {is_vulnerable: true, cve: 'CVE-2024-1234'})
RETURN [n IN nodes(path) | n.name] AS call_chain, length(path) AS depth
ORDER BY depth LIMIT 5;
```

The Neo4j approach excels at:
- Very deep traversals (100+ hops) where recursive CTEs become slow
- Real-time graph analytics (PageRank, community detection, shortest path)
- Visual graph exploration for security analysts

---

## Table Count Summary

| Category | Tables | Notes |
|----------|--------|-------|
| Relational Core | 5 | Organization, project, user, scan, policy |
| Graph Layer | 2 | graph_node + graph_edge (universal graph schema) |
| Findings | 1 | Graph-enriched findings with node references |
| **Total** | **8** | Compact schema; complexity is in graph relationships, not table count |

---

## Key Design Decisions

1. **Universal graph schema (2 tables) vs entity-specific tables**: Rather than separate tables for dependency relationships, call graphs, maintainer links, and provenance chains, all graph relationships use the same `graph_node`/`graph_edge` structure. The `node_type` and `edge_type` columns provide the typing. This enables new relationship types (e.g., "LICENSE_INCOMPATIBLE_WITH") to be added without schema changes.

2. **Denormalised finding attributes**: The `finding` table duplicates `component_purl`, `vulnerability_id`, `cvss_score` etc. from graph nodes. This avoids JOINing to the graph layer for the most common query pattern (listing findings sorted by risk score). The graph layer is used for traversal queries; the relational layer is used for CRUD and filtering.

3. **Reachability as a graph traversal result**: Unlike Models 1 and 3 where reachability is stored as a simple enum, this model stores `reachable_path_count` and `shortest_path_length` -- metrics that only a graph model can efficiently compute. A finding with 15 reachable paths is more urgent than one with 1.

4. **ltree for materialised paths**: The `path` column on `graph_node` uses PostgreSQL's `ltree` extension for fast hierarchical queries. A component's path might be `project.direct_deps.express.body_parser.qs`, enabling queries like "find all nodes under express" without recursive CTEs.

5. **Edge weights for risk propagation**: The `weight` column on edges enables weighted graph algorithms. A DEPENDS_ON edge might have weight based on dependency scope (runtime=1.0, dev=0.3, test=0.1). An AFFECTS edge might have weight based on CVSS score. This enables "weighted blast radius" calculations where a critical vulnerability through a runtime dependency path scores higher than a low-severity one through a dev dependency.

6. **Call graph as first-class graph data**: Function-level call graphs are stored as FUNCTION nodes connected by CALLS edges. This is the core data structure for reachability analysis. When an LLM-assisted call graph analyzer processes a project, it populates FUNCTION nodes and CALLS edges. Finding reachability then becomes a simple path existence query in the graph.

7. **Maintainer and registry as graph nodes**: Supply chain provenance analysis requires understanding who publishes packages and where. Modelling maintainers and registries as graph nodes enables queries like "find all packages in my project maintained by a single person" (bus factor analysis) or "find packages whose maintainer changed in the last 90 days" (takeover detection).

8. **PostgreSQL-native with Neo4j escape hatch**: The model is designed to work entirely in PostgreSQL using recursive CTEs and ltree. For organisations that outgrow PostgreSQL's graph query performance (typically at millions of nodes with deep traversals), the `graph_node`/`graph_edge` tables can be synchronised to Neo4j via CDC (change data capture) without changing the application's write path.
