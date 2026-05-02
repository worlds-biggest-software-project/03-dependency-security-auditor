# Standards & API Reference

> Project: Dependency Security Auditor · Generated: 2026-05-03

## Industry Standards & Specifications

### ISO Standards

**ISO/IEC 27001:2022 — Information Security Management**
- https://www.iso.org/standard/27001
- Specifies requirements for information security management systems (ISMS) including supply chain risk management (sections A5.19–A5.23), supplier relationship management, and vendor security assessments. Critical for organizations managing third-party dependency risks.

**ISO/IEC 5962:2021 — Software Bill of Materials (SPDX)**
- https://www.iso.org/standard/80974
- Standardizes the SPDX (Software Package Data Exchange) format for software bill of materials, originally developed by the Linux Foundation. ISO/IEC 5962 is the international standard for SBOM generation and compliance, preferred for license compliance and supply chain transparency.

**ISO 28000:2022 — Security and Resilience**
- https://www.iso.org/standard/80991
- Defines security management system requirements for supply chain organizations. Supersedes ISO 28000:2007 and mandates formal supply chain risk management processes, including vulnerability management and third-party controls relevant to software dependencies.

**ISO/SAE 21434:2021 — Cybersecurity for Road Vehicles**
- https://www.iso.org/standard/70918
- Mandates cybersecurity management requirements for automotive systems, including SBOM generation and vulnerability management requirements for embedded software dependencies. Critical for automotive software supply chains.

### W3C & IETF Standards

**RFC 6749 — The OAuth 2.0 Authorization Framework**
- https://datatracker.ietf.org/doc/html/rfc6749
- Defines OAuth 2.0 as the industry-standard authorization protocol for secure API access. Essential for SCA tool integrations that require secure authentication to source code repositories, package managers, and vulnerability databases.

**RFC 8252 — OAuth 2.0 for Native Apps**
- https://www.rfc-editor.org/rfc/rfc8252.html
- Specifies security best practices for OAuth 2.0 implementation in native applications. Relevant for CLI-based SCA tools (Snyk CLI, Trivy, Grype) requiring secure credential handling.

**RFC 9110 — HTTP Semantics (obsoletes RFC 7231)**
- https://www.rfc-editor.org/rfc/rfc9110.html
- Defines HTTP/1.1 semantics, status codes, and headers. Foundational for REST APIs used by dependency scanners (Snyk REST API, OSV API, Dependabot API).

**RFC 8288 — Web Linking**
- https://datatracker.ietf.org/doc/html/rfc8288
- Specifies the Link header field for expressing relationships between resources and pagination in REST APIs. Used by OSV API and other SCA tool APIs for navigating vulnerability data.

**RFC 6838 — Media Type Specifications and Registration Procedures**
- https://www.rfc-editor.org/rfc/rfc6838
- Standardizes media type definitions (application/json, application/xml) essential for structured vulnerability data exchange between SCA tools and integrations.

### Data Model & API Specifications

**OpenAPI Specification v3.2.0**
- https://spec.openapis.org/oas/v3.2.0.html
- Defines a machine-readable standard for describing REST APIs. OpenAPI 3.2.0 (September 2025) adds streaming media support (SSE, JSON Lines) relevant for real-time vulnerability data feeds, structured tag nesting, and OAuth 2.0 Device Authorization Flow. Most modern SCA APIs document themselves via OpenAPI (Snyk, OSV, GitHub Dependabot).

**OpenAPI 3.1.0 — Full JSON Schema Compatibility**
- https://swagger.io/specification/
- Introduces full compatibility with JSON Schema Draft 2020-12, enabling conditional validation (if/then/else), tuple validation, and standardized example arrays in API definitions. Critical for complex vulnerability data schemas.

**JSON Schema (Draft 2020-12)**
- https://json-schema.org/
- Provides declarative vocabulary for validating, annotating, and interacting with JSON documents. Used in OSV schema, CycloneDX, and SBOM definitions for structured vulnerability data representation.

**GraphQL Core Specification**
- https://spec.graphql.org/
- Defines a query language for APIs with strong typing and introspection. Emerging alternative to REST for vulnerability data queries; some SCA tools provide GraphQL endpoints alongside REST APIs.

### SBOM Standards & Specifications

**CycloneDX (OWASP)**
- https://cyclonedx.org/
- Purpose-built SBOM standard for security use cases. Supports component-level vulnerability data, vulnerability disclosure (VEX), software services, and machine learning model SBOMs. Required format under EU Cyber Resilience Act (CRA); supported by Snyk, Trivy, Grype, and most modern SCA tools.

**SPDX (ISO/IEC 5962:2021)**
- https://spdx.dev/
- Comprehensive, standards-based SBOM format emphasizing license compliance, copyright attribution, and supply chain provenance. Originally developed by the Linux Foundation; mandated by NTIA minimum elements guidance. Excellent for legal and procurement compliance.

**Software Artifact Supply Chain Provenance (SLSA) v1.1**
- https://slsa.dev/
- OpenSSF framework defining four levels (SLSA 0–3) of build integrity controls and provenance attestations. Enables SCA tools to verify the integrity of transitive dependencies through cryptographic provenance evidence.

### Vulnerability Scoring & Prioritization Standards

**CVSS v3.1 — Common Vulnerability Scoring System**
- https://www.first.org/cvss/v3.1/
- Industry-standard vector for expressing vulnerability severity (0–10 scale) based on technical attack surface (attack vector, complexity, privileges, impact). Static score assigned at CVE publication; does not reflect real-world exploitability or organizational context.

**EPSS v4 (March 2025) — Exploit Prediction Scoring System**
- https://www.first.org/epss/
- Machine-learning model producing dynamic probability scores (0–1) for CVE exploitation likelihood within 30 days. Updated continuously as new threat intelligence arrives, addressing CVSS's static nature. Critical for prioritizing remediation when 90%+ of reported CVEs remain theoretical threats in production environments.

**CISA Known Exploited Vulnerabilities (KEV) Catalog**
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Real-time catalogue of CVEs with confirmed active exploitation. Integrated by Grype, Endor Labs, and other modern SCA tools; used to flag the rarest, most actionable vulnerabilities requiring immediate attention.

**NVD (National Vulnerability Database)**
- https://nvd.nist.gov/
- Authoritative CVE repository maintained by NIST. Primary vulnerability data source for most SCA tools; provides CVSS scores, affected version ranges, and remediation guidance. NVD API moved to rate-limited endpoint in 2024.

### Open Source Vulnerability Standards

**OSV (Open Source Vulnerabilities) Schema & Database**
- https://google.github.io/osv.dev/
- Google-maintained vulnerability schema and aggregated database covering 24+ ecosystems (PyPI, npm, crates.io, Maven, Go, RubyGems, NuGet, etc.). Treats open-source as first-class citizen with version and commit-hash precision. Increasingly preferred over NVD-only approaches for ecosystem-specific vulnerability accuracy.

**OSV-Scalibr Dependency Vulnerability Scanner**
- https://google.github.io/osv-scanner/
- Official CLI frontend to OSV database supporting multiple languages and package managers. Queries OSV API and provides guided remediation without relying on proprietary SCA tools.

### Supply Chain Security & Risk Management Standards

**NIST SP 800-218 v1.1 — Secure Software Development Framework (SSDF)**
- https://csrc.nist.gov/pubs/sp/800/218/final
- Framework of 12 secure software development practices grouped into four categories (Prepare, Protect, Produce, Review). Practice PW.4 specifically mandates reuse of existing, well-secured components and verification of their integrity—directly driving SCA adoption. NIST SP 800-218A extends framework for generative AI and dual-use foundation models. SP 800-218 Rev. 1 (draft, 2025) includes updated guidance with new practices and AI-specific recommendations.

**NIST SP 800-161 Rev. 1 — Cybersecurity Supply Chain Risk Management (C-SCRM)**
- https://csrc.nist.gov/pubs/sp/800/161/r1
- Comprehensive guidance for federal agencies and contractors on managing supply chain cybersecurity risks. Mandates SCA-equivalent controls, vendor risk assessments, and continuous vulnerability monitoring for software dependencies. Complements SSDF with broader organizational risk management context.

**NIST SP 800-53 Rev. 5 — Security and Privacy Controls**
- https://csrc.nist.gov/pubs/sp/800/53/r5
- Family of security controls including SA-3 (System Development Life Cycle) and SA-4 (Acquisition Process) which mandate secure software supply chain practices, component vetting, and vulnerability management. Widely referenced in federal procurement (FedRAMP, Department of Defense) and healthcare (HIPAA).

**EU Cyber Resilience Act (CRA) — Directive (EU) 2024/2847**
- https://ec.europa.eu/environment/legal-notices_en
- Entered into force December 10, 2024. Requires machine-readable SBOM (CycloneDX or SPDX) and vulnerability monitoring for all products with digital elements sold in EU. Main obligations effective December 11, 2027; vulnerability reporting to ENISA mandated from September 11, 2026 (24-hour deadline). Drives global SBOM and SCA adoption.

**Executive Order 14028 — Improving the Nation's Cybersecurity (as modified by EO 14306, June 2025)**
- https://www.whitehouse.gov/briefing-room/presidential-actions/2021/05/12/executive-order-on-improving-the-nations-cybersecurity/
- US executive order originally mandating federal agencies procure software only from producers attesting to SSDF compliance. EO 14306 (June 2025) removed centralized CISA attestation validation and associated FAR mandate, but SSDF remains de facto standard for federal contractors.

### Authentication & Access Control Standards

**OpenID Connect Core 1.0**
- https://openid.net/specs/openid-connect-core-1_0.html
- Identity layer built on OAuth 2.0, answering "who is this user?" Essential for SCA SaaS platforms (Snyk, Endor Labs) integrating with GitHub, GitLab, and enterprise identity providers. Enables federated access control for vulnerability findings.

---

## Similar Products — Developer Documentation & APIs

### Snyk

- **Description:** Developer-first SaaS platform providing Software Composition Analysis (SCA) across 40+ language ecosystems. Differentiators: reachability-based prioritization identifying whether vulnerable code is actually callable, AI-powered fix PR generation, and real-time IDE integration. Proprietary security model with machine-learning-enhanced vulnerability scoring.

- **API Documentation:** https://docs.snyk.io/snyk-api

- **REST API:** https://docs.snyk.io/snyk-api/rest-api — Full RESTful API for programmatic access to projects, vulnerabilities, and organization data.

- **Webhooks API:** https://docs.snyk.io/snyk-api/using-specific-snyk-apis/webhooks-apis — Event-driven webhook system supporting recurring scans, push events, and real-time notifications with HMAC-SHA256 signature verification.

- **SDKs/Libraries:**
  - Snyk CLI (Apache-2.0): https://github.com/snyk/cli
  - Python SDK: https://github.com/snyk/snyk-python-api
  - TypeScript/JavaScript: npm package snyk

- **Developer Guide:** https://docs.snyk.io/integrations — Integration guides for GitHub, GitLab, Bitbucket, Azure DevOps, Jenkins, CircleCI, and multiple IDEs.

- **Standards:** REST/JSON API (OpenAPI-documented), OAuth 2.0 authentication, webhooks with HMAC signing.

- **Authentication:** API tokens, OAuth 2.0 (for SaaS), GitHub/GitLab OAuth delegation.

---

### Trivy (Aqua Security)

- **Description:** Open-source (Apache-2.0) vulnerability scanner with the broadest target coverage: container images, VM images, filesystems, Git repositories, Kubernetes clusters, AWS accounts. Multi-scanner supporting OS packages, language dependencies, secrets, misconfigurations, and IaC scanning. SBOM generation (SPDX, CycloneDX) and license scanning in single binary.

- **GitHub Repository:** https://github.com/aquasecurity/trivy

- **Official Documentation:** https://trivy.dev/

- **SBOM Generation Guide:** https://trivy.dev/docs/latest/supply-chain/sbom/ — Comprehensive SBOM generation with CycloneDX and SPDX format support.

- **Container Image Scanning:** https://trivy.dev/docs/latest/guide/target/container_image/

- **SDKs/Libraries:**
  - Trivy CLI (Apache-2.0): https://github.com/aquasecurity/trivy/releases
  - Go library: github.com/aquasecurity/trivy/pkg — embedded scanning in Go applications
  - Docker image: https://hub.docker.com/r/aquasec/trivy

- **Developer Guide:** https://trivy.dev/docs/latest/ — Comprehensive documentation for all target types.

- **Standards:** Output in SARIF, JSON, SPDX, SPDX-JSON, CycloneDX, GitHub formats. Queryable JSON output for programmatic parsing.

- **Authentication:** File-based scanning (no authentication); container registry authentication via Docker config or environment variables.

---

### Grype / Syft (Anchore)

- **Description:** Complementary open-source tools (Apache-2.0): Syft generates SBOMs from container images and filesystems; Grype scans SBOMs and filesystems for vulnerabilities with composite risk scoring (CVSS + EPSS + KEV catalog status). Grype's risk-weighted output prioritizes the most actionable vulnerabilities.

- **GitHub Repositories:**
  - Grype: https://github.com/anchore/grype
  - Syft: https://github.com/anchore/syft

- **Official Documentation:** https://oss.anchore.com/

- **Getting Started Guide:** https://oss.anchore.com/docs/guides/vulnerability/getting-started/

- **SBOM Generation (Syft):** Syft generates SBOMs in SPDX, SPDX-JSON, and CycloneDX formats.

- **SDKs/Libraries:**
  - Grype CLI (Apache-2.0): https://github.com/anchore/grype/releases
  - Syft CLI (Apache-2.0): https://github.com/anchore/syft/releases
  - Go libraries available: github.com/anchore/grype, github.com/anchore/syft

- **Integration:** Compatible with SBOMs from any SPDX or CycloneDX generator; can scan locally-generated or pre-existing SBOM files.

- **Standards:** OpenAPI-compatible output (JSON), SPDX/CycloneDX SBOM compatibility, CVSS/EPSS risk scoring integration.

- **Authentication:** No authentication required for CLI scanning; database updates via public vulnerability feeds.

---

### GitHub Dependabot

- **Description:** Zero-cost, GitHub-native dependency updater and vulnerability alerter. Automatically opens pull requests for CVE-affected direct dependencies and version updates. Deeply integrated with GitHub Security Advisory database. April 2026 feature: Dependabot PRs now assignable to AI coding agents for automated remediation.

- **REST API Documentation:** https://docs.github.com/en/rest/dependabot/alerts

- **API Endpoints:**
  - Dependabot Alerts: `/repos/{owner}/{repo}/dependabot/alerts`
  - Dependabot Security Updates: Query alert status and severity via REST

- **Configuration:** https://docs.github.com/en/code-security/dependabot/dependabot-version-updates/configuring-dependabot-version-updates — `.github/dependabot.yml` for version updates and security update configuration.

- **Webhooks:** dependabot_alert webhook event for real-time vulnerability notifications to external systems.

- **Developer Guide:** https://docs.github.com/en/code-security/getting-started/dependabot-quickstart-guide

- **Supported Ecosystems:** 20+ package managers (npm, pip, Maven, Cargo, Go modules, NuGet, Composer, etc.).

- **Standards:** REST/JSON API (GitHub GraphQL also available), OAuth via GitHub App tokens.

- **Authentication:** Personal access tokens (classic) with `repo` or `security_events` scope; GitHub App installation tokens.

- **Known Gaps:** GitHub-only (no GitLab, Bitbucket support); no reachability analysis; supply-chain trust risk (documented April 2026 axios malware incident).

---

### OSV-Scanner (Google)

- **Description:** Official CLI frontend to Google's OSV vulnerability database. Queries 24+ ecosystem-specific sources (PyPI, npm, RubyGems, Maven, crates.io, Go, NuGet, etc.) with precise version/commit-hash matching. Open-source (Apache-2.0), ecosystem-aware, and privacy-preserving (local scan, batch query capability).

- **GitHub Repository:** https://github.com/google/osv-scanner

- **Official Documentation:** https://google.github.io/osv-scanner/

- **OSV API Documentation:** https://google.github.io/osv.dev/api/

- **REST API Endpoints:**
  - Query by version: `POST /v1/query` with payload `{"version": "X.Y.Z", "package": {"name": "pkg", "ecosystem": "PyPI"}}`
  - Query by commit: `POST /v1/query` with payload `{"commit": "abc123..."}`
  - Batch query: `POST /v1/query/batch`
  - Get vulnerability: `GET /v1/vulns/{id}`

- **SDKs/Libraries:**
  - OSV-Scanner CLI (Apache-2.0): https://github.com/google/osv-scanner/releases
  - Go library: github.com/google/osv-scalibr — dependency analysis library
  - API client examples: available in repository

- **Developer Guide:** https://google.github.io/osv-scanner/usage/

- **Standards:** JSON-based REST API, OSV schema for vulnerability data, ecosystem-specific package manager integration.

- **Authentication:** No authentication required; API rate limits apply (batch queries recommended for high volume).

---

### Renovate (Mend)

- **Description:** Automated dependency update bot supporting 60+ package managers (broadest ecosystem coverage). Open-source (AGPL-3.0) with commercial cloud hosting (Mend Renovate). Configurable via YAML presets; integrates with GitHub, GitLab, Gitea, Bitbucket. Queries OSV/GitHub Advisories for immediate security-triggered PRs. Flexible automerge rules for low-risk updates.

- **GitHub Repository:** https://github.com/renovatebot/renovate

- **Official Documentation:** https://docs.renovatebot.com/

- **Configuration Options:** https://docs.renovatebot.com/configuration-options/

- **Self-Hosted Configuration:** https://docs.renovatebot.com/self-hosted-configuration/ — Full guide for on-premise deployment.

- **SDKs/Libraries:**
  - Renovate CLI (AGPL-3.0): https://github.com/renovatebot/renovate/releases
  - npm package: renovate
  - Docker image: renovate/renovate

- **Cloud Hosting:** https://www.mend.io/renovate/ — Managed Renovate service by Mend.

- **Developer Guide:** Configuration management, preset sharing, webhook setup.

- **Standards:** YAML-based configuration (renovate.json or package.json extension), REST/webhook integration with VCS platforms, JSON output for dependency detection.

- **Authentication:** OAuth with GitHub/GitLab; personal access tokens for self-hosted instances.

---

### OSV-Scalibr (Google)

- **Description:** Go library powering open-source dependency vulnerability scanning. Integrates with OSV API and supports multiple package managers through modular extractors. Designed for embedding in custom tools and CI/CD pipelines.

- **GitHub Repository:** https://github.com/google/osv-scalibr

- **Go Package:** `github.com/google/osv-scalibr`

- **Documentation:** Available in repository README and Go package documentation.

- **Integration:** Can be embedded in applications requiring dependency vulnerability analysis without external API calls (local analysis).

---

### OWASP Dependency-Check

- **Description:** Longest-established open-source SCA tool (Apache-2.0) using NIST NVD as primary data source. Supports Maven, Gradle, Jenkins, Ant, and direct CLI scanning. Includes historical CPE-to-CVE matching but high false-positive rates. NVD API rate-limiting (2024) requires caching or external database strategies in CI/CD.

- **GitHub Repository:** https://github.com/dependency-check/DependencyCheck

- **Official Project:** https://owasp.org/www-project-dependency-check/

- **Jenkins Plugin:** https://plugins.jenkins.io/dependency-check-jenkins-plugin/ — Deep Jenkins integration with report generation and threshold configuration.

- **Maven Plugin:** Available via Maven Central; integrated into Maven verify lifecycle.

- **NVD API Integration:** Version 9.0.0+ uses NVD API (rate-limited); API key highly recommended.

- **SDKs/Libraries:**
  - CLI (Apache-2.0): https://github.com/dependency-check/DependencyCheck/releases
  - Maven plugin: org.owasp:dependency-check-maven
  - Gradle plugin: org.owasp.dependencycheck
  - Jenkins plugin (see above)

- **Standards:** Reports in HTML, JSON, XML, SARIF formats. CPE-to-CVE matching against NVD.

- **Authentication:** Optional NVD API key for authenticated rate-limited access; supports proxy configuration.

---

## Standards Integration & Compliance Notes

### SBOM and Regulatory Alignment
- **EU CRA Compliance:** CycloneDX and SPDX both meet EU Cyber Resilience Act requirements. CycloneDX is security-focused; SPDX is license-focused. Tools like Snyk, Trivy, Grype/Syft, and Renovate support both formats.

### Vulnerability Prioritization
- Modern SCA tools (Snyk, Grype, Endor Labs) integrate CVSS, EPSS, and CISA KEV data for risk-weighted prioritization. Legacy tools (OWASP Dependency-Check, Renovate) rely primarily on CVSS.

### Provenance & Supply Chain Integrity
- SLSA v1.1 attestations enable SCA tools to verify build integrity of transitive dependencies. Emerging support in tools like sigstore, in-toto, and Snyk.

### Authentication & Access Control
- All major SCA APIs follow OAuth 2.0 and OpenID Connect patterns for secure authentication to VCS platforms, package registries, and enterprise identity providers.

---

## Emerging Standards & Future Directions

### Artifact Attestations (SLSA + Sigstore)
- Industry moving toward cryptographically signed provenance attestations for all published software artifacts. Enables SCA tools to verify integrity of dependencies without relying solely on CVE databases.

### AI-Native Supply Chain Risk
- New research (Zahan et al., 2025; Deng et al., 2025) indicates machine-learning analysis of call graphs and reachability can reduce false-positive noise by 90%. Standards for embedding call graphs in SBOMs and CI/CD attestations are in early stages.

### Unified SBOM/VEX Standards
- OpenSSF initiatives (Protobom, BomCTL) working on seamless interoperability between CycloneDX and SPDX for unified supply chain visibility. Vulnerability Exploitability eXchange (VEX) standardization in progress.

### Ecosystem-Specific Registries
- OSV model (24+ ecosystems, each with native advisories) becoming preferred over NVD-only approaches. Expect increased adoption of ecosystem-specific vulnerability feeds over centralized NVD dependency.

---

## Summary

This Dependency Security Auditor project operates within a robust and rapidly evolving standards ecosystem. Key architectural decisions align with:

1. **Vulnerability Data:** OSV schema and database increasingly preferred over NVD-only approaches for open-source ecosystem precision.
2. **SBOM Generation:** Both CycloneDX (security) and SPDX (license) are required for regulatory compliance (EU CRA, NIST NTIA, federal procurement).
3. **Risk Prioritization:** EPSS v4 integration critical for noise reduction; CVSS alone insufficient for actionable prioritization.
4. **Authentication:** OAuth 2.0 and OpenID Connect required for enterprise integrations with GitHub, GitLab, GitLab, and identity platforms.
5. **Supply Chain Integrity:** SLSA provenance and sigstore attestations emerging as standards for validating transitive dependency integrity.
6. **Regulatory Alignment:** EU CRA (Dec 2027), NIST SSDF/C-SCRM, and Executive Orders 14028/14306 drive SCA adoption globally.

For detailed API integration, prefer REST endpoints documented in OpenAPI 3.1+ format. For enterprise deployments, plan for OAuth 2.0 integration and multi-ecosystem SBOM support (CycloneDX + SPDX).
