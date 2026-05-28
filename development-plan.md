# Dependency Security Auditor — Phased Development Plan

> Project: 003-dependency-security-auditor · Created: 2026-05-11
> Purpose: Provide sufficient detail for Claude Code (Opus) to implement each phase end-to-end.

---

## Technology Decisions

| Concern | Choice | Rationale |
|---------|--------|-----------|
| Language | Python 3.12+ | LLM integration (openai, anthropic SDKs), rich ecosystem for AST/call-graph analysis (tree-sitter, ast module), strong package-manager parsing libraries, dominant in security tooling |
| API framework | FastAPI 0.115+ | Native async, automatic OpenAPI 3.1 spec generation (required for our own API docs and dogfooding), Pydantic v2 for request/response validation, dependency injection for auth/config |
| Database | PostgreSQL 16 (via asyncpg) + SQLite for CLI-only mode | PostgreSQL for server/SaaS deployments (JSONB for flexible vuln metadata, full-text search for advisory text); SQLite for zero-ops CLI scanning without external deps |
| ORM / migrations | SQLAlchemy 2.0 (async) + Alembic | Type-safe ORM with async support; Alembic for versioned schema migrations; SQLAlchemy supports both PostgreSQL and SQLite backends |
| Task queue | Celery 5.4 + Redis | Async workloads: webhook processing, LLM-powered reachability analysis, SBOM generation, fix-PR generation. Redis as broker and result backend; lightweight enough for self-hosted |
| Cache | Redis 7 | Vulnerability data caching (OSV, NVD responses), EPSS score caching, call-graph memoization |
| Frontend | None (Phase 1-6); React + Next.js 15 (Phase 7+) | MVP is CLI + API first. Web dashboard deferred to later phases when core value is proven. Next.js for SSR dashboard with real-time vulnerability feeds |
| CLI framework | Click 8.1 + Rich | Click for composable CLI commands; Rich for formatted terminal output (tables, progress bars, severity coloring) |
| Containerisation | Docker + docker-compose | Self-hosted deployment target; multi-stage builds for minimal image size; compose for PostgreSQL + Redis + API + worker topology |
| Testing framework | pytest 8 + pytest-asyncio + pytest-cov | Standard Python testing; async test support for FastAPI and Celery; coverage enforcement |
| Code quality | Ruff (linter + formatter) + mypy (strict) + pre-commit | Ruff replaces flake8+black+isort in one tool; mypy strict mode for type safety; pre-commit hooks for CI parity |
| Package manager | uv | Fast dependency resolution and lockfile generation; replaces pip + pip-tools; reproducible builds |
| SBOM libraries | cyclonedx-python-lib, spdx-tools | CycloneDX 1.5 and SPDX 2.3 generation per EU CRA and NTIA requirements |
| Vulnerability data | OSV API (primary), NVD API 2.0 (secondary), GitHub Advisory API | OSV for ecosystem-specific precision (24+ ecosystems); NVD for CVSS enrichment; GitHub Advisory for patch link coverage |
| Risk scoring | EPSS API (FIRST.org), CISA KEV catalog | EPSS v4 for exploit probability; KEV for confirmed active exploitation; combined with CVSS and reachability for composite score |
| Code parsing | tree-sitter (multi-language AST), Python ast module | Tree-sitter for cross-language call graph construction (supports 40+ grammars); Python ast for Python-specific deep analysis |
| LLM integration | Anthropic Claude API (primary), OpenAI API (fallback) | Claude for code understanding, reachability reasoning, fix-PR generation, natural-language policy translation |
| Git platform SDKs | PyGithub, python-gitlab, atlassian-python-api | PR creation, PR decoration, webhook handling for GitHub, GitLab, Bitbucket |
| SARIF output | sarif-om | SARIF 2.1.0 output for GitHub Advanced Security upload and IDE integration |
| Package manifest parsing | Custom parsers + packaging, tomli, requirements-parser | Parse lockfiles: package-lock.json, yarn.lock, Pipfile.lock, poetry.lock, go.sum, Cargo.lock, Gemfile.lock, packages.lock.json |

### Project Structure

```
dependency-security-auditor/
├── pyproject.toml
├── uv.lock
├── Dockerfile
├── docker-compose.yml
├── alembic.ini
├── alembic/
│   ├── env.py
│   └── versions/
├── src/
│   └── dsa/
│       ├── __init__.py
│       ├── cli/
│       │   ├── __init__.py
│       │   ├── main.py              # Click CLI entrypoint
│       │   ├── scan.py              # scan subcommand
│       │   ├── sbom.py              # sbom generation subcommand
│       │   ├── policy.py            # policy management subcommand
│       │   └── output.py            # Rich formatters
│       ├── api/
│       │   ├── __init__.py
│       │   ├── app.py               # FastAPI application factory
│       │   ├── routes/
│       │   │   ├── __init__.py
│       │   │   ├── scans.py         # POST /scans, GET /scans/{id}
│       │   │   ├── projects.py      # CRUD for monitored projects
│       │   │   ├── vulnerabilities.py  # GET /vulnerabilities, filters
│       │   │   ├── sbom.py          # SBOM generation endpoints
│       │   │   ├── policies.py      # Policy CRUD
│       │   │   ├── webhooks.py      # VCS webhook receivers
│       │   │   └── health.py        # Healthcheck + readiness
│       │   ├── middleware/
│       │   │   ├── __init__.py
│       │   │   ├── auth.py          # API key + OAuth middleware
│       │   │   └── rate_limit.py    # Rate limiting
│       │   └── deps.py              # FastAPI dependency injection
│       ├── core/
│       │   ├── __init__.py
│       │   ├── config.py            # Pydantic Settings model
│       │   ├── exceptions.py        # Domain exceptions
│       │   └── logging.py           # Structured logging setup
│       ├── models/
│       │   ├── __init__.py
│       │   ├── base.py              # SQLAlchemy base + mixins
│       │   ├── project.py           # Project model
│       │   ├── scan.py              # Scan + ScanResult models
│       │   ├── vulnerability.py     # Vulnerability + Advisory models
│       │   ├── dependency.py        # Dependency + DependencyGraph models
│       │   ├── sbom.py              # SBOM record model
│       │   ├── policy.py            # Policy + PolicyViolation models
│       │   └── fix_pr.py            # FixPR model
│       ├── schemas/
│       │   ├── __init__.py
│       │   ├── scan.py              # Pydantic request/response schemas
│       │   ├── vulnerability.py
│       │   ├── dependency.py
│       │   ├── sbom.py
│       │   ├── policy.py
│       │   └── common.py            # Pagination, filters, enums
│       ├── services/
│       │   ├── __init__.py
│       │   ├── scanner.py           # Orchestrates scan workflow
│       │   ├── manifest_parser.py   # Lockfile/manifest parsing
│       │   ├── vuln_matcher.py      # Matches deps to vulns
│       │   ├── risk_scorer.py       # CVSS + EPSS + KEV + reachability
│       │   ├── sbom_generator.py    # CycloneDX + SPDX generation
│       │   ├── fix_generator.py     # Fix PR creation logic
│       │   ├── policy_engine.py     # Policy evaluation engine
│       │   ├── reachability.py      # Call graph + reachability analysis
│       │   └── nl_policy.py         # Natural language → policy rules
│       ├── integrations/
│       │   ├── __init__.py
│       │   ├── osv.py               # OSV API client
│       │   ├── nvd.py               # NVD API 2.0 client
│       │   ├── github_advisory.py   # GitHub Advisory client
│       │   ├── epss.py              # EPSS API client
│       │   ├── kev.py               # CISA KEV catalog client
│       │   ├── github.py            # GitHub PR/webhook integration
│       │   ├── gitlab.py            # GitLab PR/webhook integration
│       │   ├── bitbucket.py         # Bitbucket PR/webhook integration
│       │   └── llm.py               # LLM provider abstraction
│       ├── parsers/
│       │   ├── __init__.py
│       │   ├── base.py              # Abstract parser interface
│       │   ├── npm.py               # package-lock.json, yarn.lock
│       │   ├── python.py            # Pipfile.lock, poetry.lock, requirements.txt
│       │   ├── maven.py             # pom.xml, gradle.lockfile
│       │   ├── go.py                # go.sum, go.mod
│       │   ├── cargo.py             # Cargo.lock
│       │   ├── ruby.py              # Gemfile.lock
│       │   └── nuget.py             # packages.lock.json
│       └── workers/
│           ├── __init__.py
│           ├── celery_app.py        # Celery configuration
│           ├── scan_worker.py       # Async scan execution
│           ├── fix_worker.py        # Async fix-PR generation
│           └── webhook_worker.py    # Webhook processing
├── tests/
│   ├── conftest.py                  # Shared fixtures
│   ├── fixtures/
│   │   ├── manifests/               # Sample lockfiles per ecosystem
│   │   ├── advisories/              # Sample OSV/NVD responses
│   │   ├── call_graphs/             # Sample ASTs and call graphs
│   │   └── policies/               # Sample policy definitions
│   ├── unit/
│   │   ├── test_manifest_parser.py
│   │   ├── test_vuln_matcher.py
│   │   ├── test_risk_scorer.py
│   │   ├── test_sbom_generator.py
│   │   ├── test_policy_engine.py
│   │   └── test_reachability.py
│   ├── integration/
│   │   ├── test_osv_client.py
│   │   ├── test_scan_workflow.py
│   │   ├── test_api_routes.py
│   │   └── test_fix_generator.py
│   └── e2e/
│       ├── test_cli_scan.py
│       └── test_webhook_flow.py
└── docs/
    └── openapi-overrides.yml        # OpenAPI spec customizations
```

---

## Phase 1: Foundation & Configuration

### Purpose

Establish the project skeleton, build system, configuration management, database schema, and core abstractions. After this phase, the project builds, runs a health check endpoint, connects to the database, and passes a minimal test suite. Every subsequent phase adds capability on top of this foundation.

### Tasks

#### 1.1 — Project Scaffold & Build System

**What**: Initialize the Python project with uv, pyproject.toml, Docker support, and code quality tooling.

**Design**:

`pyproject.toml` (key sections):
```toml
[project]
name = "dependency-security-auditor"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = [
    "fastapi>=0.115",
    "uvicorn[standard]>=0.32",
    "sqlalchemy[asyncio]>=2.0",
    "asyncpg>=0.30",
    "aiosqlite>=0.20",
    "alembic>=1.14",
    "pydantic>=2.10",
    "pydantic-settings>=2.7",
    "click>=8.1",
    "rich>=13.9",
    "httpx>=0.28",
    "celery[redis]>=5.4",
    "redis>=5.2",
]

[project.optional-dependencies]
dev = [
    "pytest>=8.3",
    "pytest-asyncio>=0.24",
    "pytest-cov>=6.0",
    "pytest-httpx>=0.35",
    "ruff>=0.8",
    "mypy>=1.14",
    "pre-commit>=4.0",
]

[project.scripts]
dsa = "dsa.cli.main:cli"
```

`Dockerfile` (multi-stage):
```dockerfile
FROM python:3.12-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev
COPY src/ src/

FROM python:3.12-slim AS runtime
WORKDIR /app
COPY --from=builder /app /app
ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8000
CMD ["uvicorn", "dsa.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
```

`docker-compose.yml`:
```yaml
services:
  api:
    build: .
    ports: ["8000:8000"]
    env_file: .env
    depends_on: [postgres, redis]
  worker:
    build: .
    command: celery -A dsa.workers.celery_app worker -l info
    env_file: .env
    depends_on: [postgres, redis]
  postgres:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: dsa
      POSTGRES_USER: dsa
      POSTGRES_PASSWORD: dsa_dev
    volumes: [pgdata:/var/lib/postgresql/data]
    ports: ["5432:5432"]
  redis:
    image: redis:7-alpine
    ports: ["6379:6379"]
volumes:
  pgdata:
```

Pre-commit config (`.pre-commit-config.yaml`):
```yaml
repos:
  - repo: https://github.com/astral-sh/ruff-pre-commit
    rev: v0.8.0
    hooks:
      - id: ruff
        args: [--fix]
      - id: ruff-format
  - repo: https://github.com/pre-commit/mirrors-mypy
    rev: v1.14.0
    hooks:
      - id: mypy
        additional_dependencies: [pydantic>=2.10]
```

**Testing**:
- `Unit: pyproject.toml is valid — uv sync completes without errors`
- `Unit: ruff check passes on empty src/ package`
- `Unit: mypy --strict passes on empty src/ package`
- `Integration: docker-compose up builds all services — API container healthcheck returns 200`
- `Integration: docker-compose down --volumes cleans up without errors`

#### 1.2 — Configuration Management

**What**: Centralized configuration via Pydantic Settings, supporting environment variables, `.env` files, and CLI overrides.

**Design**:

```python
# src/dsa/core/config.py
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

class DatabaseConfig(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DSA_DB_")
    url: str = "sqlite+aiosqlite:///dsa.db"
    pool_size: int = 5
    max_overflow: int = 10
    echo: bool = False

class RedisConfig(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DSA_REDIS_")
    url: str = "redis://localhost:6379/0"

class VulnSourceConfig(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DSA_VULN_")
    osv_base_url: str = "https://api.osv.dev"
    nvd_base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: SecretStr | None = None
    github_advisory_token: SecretStr | None = None
    epss_base_url: str = "https://api.first.org/data/v1/epss"
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

class LLMConfig(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DSA_LLM_")
    provider: str = "anthropic"  # "anthropic" | "openai"
    model: str = "claude-sonnet-4-20250514"
    api_key: SecretStr | None = None
    max_tokens: int = 4096
    temperature: float = 0.0

class AppConfig(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DSA_")
    app_name: str = "Dependency Security Auditor"
    version: str = "0.1.0"
    debug: bool = False
    log_level: str = "INFO"
    log_format: str = "json"  # "json" | "text"
    api_key: SecretStr | None = None  # API authentication key
    db: DatabaseConfig = DatabaseConfig()
    redis: RedisConfig = RedisConfig()
    vuln: VulnSourceConfig = VulnSourceConfig()
    llm: LLMConfig = LLMConfig()
```

Environment variables follow the pattern `DSA_DB_URL`, `DSA_REDIS_URL`, `DSA_LLM_PROVIDER`, etc.

**Testing**:
- `Unit: default config loads with all defaults when no env vars set`
- `Unit: DSA_DB_URL env var overrides database URL`
- `Unit: DSA_LLM_API_KEY is masked in repr (SecretStr behavior)`
- `Unit: invalid log_level value raises ValidationError`
- `Unit: SQLite URL selected when DSA_DB_URL not set (zero-ops CLI mode)`

#### 1.3 — Database Schema & Models

**What**: SQLAlchemy models and Alembic migrations for core entities: projects, scans, dependencies, vulnerabilities, advisories.

**Design**:

```python
# src/dsa/models/base.py
import uuid
from datetime import datetime
from sqlalchemy import DateTime, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

class Base(DeclarativeBase):
    pass

class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

class UUIDMixin:
    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True, default=uuid.uuid4
    )
```

```python
# src/dsa/models/project.py
from sqlalchemy import String, Enum as SAEnum
from sqlalchemy.orm import Mapped, mapped_column, relationship
import enum

class VCSProvider(str, enum.Enum):
    GITHUB = "github"
    GITLAB = "gitlab"
    BITBUCKET = "bitbucket"
    LOCAL = "local"

class Project(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "projects"

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    repo_url: Mapped[str | None] = mapped_column(String(2048))
    vcs_provider: Mapped[VCSProvider] = mapped_column(
        SAEnum(VCSProvider), default=VCSProvider.LOCAL
    )
    default_branch: Mapped[str] = mapped_column(String(255), default="main")
    webhook_secret: Mapped[str | None] = mapped_column(String(255))

    scans: Mapped[list["Scan"]] = relationship(back_populates="project")
```

```python
# src/dsa/models/scan.py
import enum
from sqlalchemy import ForeignKey, String, Enum as SAEnum, Text, JSON
from sqlalchemy.orm import Mapped, mapped_column, relationship

class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"

class ScanTrigger(str, enum.Enum):
    MANUAL = "manual"
    CLI = "cli"
    WEBHOOK = "webhook"
    SCHEDULED = "scheduled"

class Scan(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "scans"

    project_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("projects.id"))
    status: Mapped[ScanStatus] = mapped_column(
        SAEnum(ScanStatus), default=ScanStatus.PENDING
    )
    trigger: Mapped[ScanTrigger] = mapped_column(SAEnum(ScanTrigger))
    commit_sha: Mapped[str | None] = mapped_column(String(40))
    branch: Mapped[str | None] = mapped_column(String(255))
    error_message: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[dict | None] = mapped_column(JSON)

    project: Mapped["Project"] = relationship(back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan")
```

```python
# src/dsa/models/dependency.py
from sqlalchemy import String, ForeignKey, Integer
from sqlalchemy.orm import Mapped, mapped_column

class Dependency(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "dependencies"

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"))
    ecosystem: Mapped[str] = mapped_column(String(50))   # npm, pypi, maven, go, cargo, rubygems, nuget
    name: Mapped[str] = mapped_column(String(500))
    version: Mapped[str] = mapped_column(String(100))
    is_direct: Mapped[bool] = mapped_column(default=True)
    depth: Mapped[int] = mapped_column(Integer, default=0)  # 0 = direct
    parent_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("dependencies.id"))
```

```python
# src/dsa/models/vulnerability.py
from sqlalchemy import String, Float, Boolean, Text, JSON, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

class Vulnerability(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "vulnerabilities"

    cve_id: Mapped[str | None] = mapped_column(String(30), index=True)
    osv_id: Mapped[str | None] = mapped_column(String(100), index=True)
    ghsa_id: Mapped[str | None] = mapped_column(String(50), index=True)
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(Text)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(200))
    epss_score: Mapped[float | None] = mapped_column(Float)  # 0.0 - 1.0
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    is_kev: Mapped[bool] = mapped_column(default=False)  # CISA KEV catalog
    severity: Mapped[str] = mapped_column(String(20))     # critical, high, medium, low, none
    affected_versions: Mapped[dict | None] = mapped_column(JSON)
    fixed_versions: Mapped[dict | None] = mapped_column(JSON)
    patch_url: Mapped[str | None] = mapped_column(String(2048))
    references: Mapped[dict | None] = mapped_column(JSON)

class Finding(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "findings"

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"))
    dependency_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("dependencies.id"))
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("vulnerabilities.id"))
    composite_score: Mapped[float] = mapped_column(Float)  # 0.0 - 10.0
    is_reachable: Mapped[bool | None] = mapped_column(default=None)  # None = not analyzed
    reachability_evidence: Mapped[str | None] = mapped_column(Text)
    recommended_fix_version: Mapped[str | None] = mapped_column(String(100))
    suppressed: Mapped[bool] = mapped_column(default=False)
    suppression_reason: Mapped[str | None] = mapped_column(String(500))

    scan: Mapped["Scan"] = relationship(back_populates="findings")
```

Initial Alembic migration creates all tables. Index on `(vulnerability.cve_id)`, `(vulnerability.osv_id)`, `(finding.scan_id, finding.composite_score DESC)`.

**Testing**:
- `Unit: all models can be instantiated with valid data`
- `Unit: ScanStatus enum has exactly four values: PENDING, IN_PROGRESS, COMPLETED, FAILED`
- `Integration: Alembic upgrade head succeeds on fresh PostgreSQL`
- `Integration: Alembic upgrade head succeeds on fresh SQLite`
- `Integration: Alembic downgrade base reverses all migrations cleanly`
- `Unit: UUIDMixin generates unique UUIDs across 1000 instances`
- `Unit: TimestampMixin sets created_at on insert`

#### 1.4 — FastAPI Application Shell & Health Endpoint

**What**: FastAPI application factory, structured logging, error handlers, and a health check endpoint.

**Design**:

```python
# src/dsa/api/app.py
from fastapi import FastAPI
from contextlib import asynccontextmanager
from dsa.core.config import AppConfig
from dsa.api.routes import health, scans, projects, vulnerabilities

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: initialize DB engine, Redis pool
    config = app.state.config
    engine = create_async_engine(config.db.url, pool_size=config.db.pool_size)
    app.state.engine = engine
    app.state.redis = Redis.from_url(config.redis.url)
    yield
    # Shutdown: close pools
    await engine.dispose()
    await app.state.redis.aclose()

def create_app(config: AppConfig | None = None) -> FastAPI:
    config = config or AppConfig()
    app = FastAPI(
        title=config.app_name,
        version=config.version,
        lifespan=lifespan,
    )
    app.state.config = config
    app.include_router(health.router)
    return app
```

```python
# src/dsa/api/routes/health.py
from fastapi import APIRouter, Response
from pydantic import BaseModel

router = APIRouter(tags=["health"])

class HealthResponse(BaseModel):
    status: str           # "ok" | "degraded" | "error"
    version: str
    database: str         # "connected" | "disconnected"
    redis: str            # "connected" | "disconnected"

@router.get("/health", response_model=HealthResponse)
async def health_check(request: Request) -> HealthResponse:
    db_status = await check_db(request.app.state.engine)
    redis_status = await check_redis(request.app.state.redis)
    overall = "ok" if db_status == "connected" and redis_status == "connected" else "degraded"
    return HealthResponse(
        status=overall,
        version=request.app.state.config.version,
        database=db_status,
        redis=redis_status,
    )
```

Structured logging via `structlog`:
```python
# src/dsa/core/logging.py
import structlog

def setup_logging(log_level: str = "INFO", log_format: str = "json"):
    processors = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
    ]
    if log_format == "json":
        processors.append(structlog.processors.JSONRenderer())
    else:
        processors.append(structlog.dev.ConsoleRenderer())
    structlog.configure(processors=processors, wrapper_class=structlog.make_filtering_bound_logger(log_level))
```

**Testing**:
- `Unit: create_app returns a FastAPI instance with correct title and version`
- `Integration: GET /health returns 200 with status "ok" when DB and Redis are available`
- `Integration: GET /health returns 200 with status "degraded" when Redis is down`
- `Unit: HealthResponse schema validates correctly`
- `Unit: structured logging outputs valid JSON when format is "json"`

---

## Phase 2: Manifest Parsing & Dependency Resolution

### Purpose

Implement parsers for all seven target ecosystems (npm, pip, Maven, Go, Cargo, Ruby, NuGet) to extract dependencies with versions from lockfiles and manifests. This is the input layer — every scan begins with dependency discovery. After this phase, the CLI can ingest a project directory and produce a complete dependency list.

### Tasks

#### 2.1 — Abstract Parser Interface & Registry

**What**: Define the base parser contract and a registry that auto-selects the correct parser based on detected manifest files.

**Design**:

```python
# src/dsa/parsers/base.py
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

@dataclass
class ParsedDependency:
    name: str
    version: str
    ecosystem: str           # npm, pypi, maven, go, cargo, rubygems, nuget
    is_direct: bool = True
    depth: int = 0
    parent: str | None = None  # parent package name for transitive deps
    integrity_hash: str | None = None  # lockfile integrity value

@dataclass
class ParseResult:
    ecosystem: str
    manifest_path: Path
    dependencies: list[ParsedDependency] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

class ManifestParser(ABC):
    """Base class for all ecosystem-specific manifest parsers."""

    ecosystem: str
    manifest_filenames: list[str]  # e.g., ["package-lock.json", "yarn.lock"]

    @abstractmethod
    def parse(self, file_path: Path) -> ParseResult:
        """Parse a manifest/lockfile and return dependencies."""
        ...

    @abstractmethod
    def can_handle(self, file_path: Path) -> bool:
        """Return True if this parser handles the given file."""
        ...

# src/dsa/services/manifest_parser.py
class ManifestParserService:
    """Discovers manifest files in a directory tree and dispatches to parsers."""

    def __init__(self) -> None:
        self._parsers: list[ManifestParser] = []

    def register(self, parser: ManifestParser) -> None:
        self._parsers.append(parser)

    def discover_and_parse(self, root: Path) -> list[ParseResult]:
        results = []
        for path in root.rglob("*"):
            for parser in self._parsers:
                if parser.can_handle(path):
                    results.append(parser.parse(path))
        return results
```

**Testing**:
- `Unit: ParsedDependency stores name, version, ecosystem, is_direct correctly`
- `Unit: ManifestParserService.register adds parser to internal list`
- `Unit: ManifestParserService.discover_and_parse with no parsers returns empty list`
- `Unit: ManifestParserService dispatches to correct parser when multiple registered`

#### 2.2 — npm Parser (package-lock.json, yarn.lock)

**What**: Parse npm and Yarn lockfiles to extract all direct and transitive dependencies with versions.

**Design**:

```python
# src/dsa/parsers/npm.py
import json
from pathlib import Path

class NpmParser(ManifestParser):
    ecosystem = "npm"
    manifest_filenames = ["package-lock.json", "yarn.lock"]

    def can_handle(self, file_path: Path) -> bool:
        return file_path.name in self.manifest_filenames

    def parse(self, file_path: Path) -> ParseResult:
        if file_path.name == "package-lock.json":
            return self._parse_package_lock(file_path)
        elif file_path.name == "yarn.lock":
            return self._parse_yarn_lock(file_path)

    def _parse_package_lock(self, file_path: Path) -> ParseResult:
        """Parse package-lock.json v2/v3 format.

        Reads 'packages' key (v2/v3) with entries like:
          "node_modules/express": {"version": "4.21.0", "resolved": "...", "integrity": "sha512-..."}
        Direct deps have depth=0, transitive deps extracted from nested structure.
        """
        ...

    def _parse_yarn_lock(self, file_path: Path) -> ParseResult:
        """Parse yarn.lock v1 format.

        Line-based format with entries like:
          express@^4.21.0:
            version "4.21.0"
            resolved "https://..."
            integrity sha512-...
        """
        ...
```

**Testing**:
- `Unit: package-lock.json v3 with 3 direct deps → 3 ParsedDependency with is_direct=True`
- `Unit: package-lock.json with nested node_modules → transitive deps with depth > 0`
- `Unit: yarn.lock with range constraints → resolved version extracted correctly`
- `Unit: empty package-lock.json → ParseResult with empty dependencies list, no errors`
- `Unit: malformed JSON → ParseResult with error message in errors list`
- `Fixture: tests/fixtures/manifests/npm/package-lock.json — real-world lockfile with 50+ deps`

#### 2.3 — Python Parser (Pipfile.lock, poetry.lock, requirements.txt)

**What**: Parse Python lockfiles and requirements files.

**Design**:

```python
# src/dsa/parsers/python.py
class PythonParser(ManifestParser):
    ecosystem = "pypi"
    manifest_filenames = [
        "Pipfile.lock", "poetry.lock", "requirements.txt",
        "requirements-dev.txt", "uv.lock"
    ]

    def _parse_pipfile_lock(self, file_path: Path) -> ParseResult:
        """Parse Pipfile.lock JSON. 'default' key = production, 'develop' = dev deps.
        Each entry: {"version": "==2.10.0", "hashes": [...]}
        """
        ...

    def _parse_poetry_lock(self, file_path: Path) -> ParseResult:
        """Parse poetry.lock TOML. [[package]] sections with name, version, category."""
        ...

    def _parse_requirements(self, file_path: Path) -> ParseResult:
        """Parse requirements.txt using requirements-parser library.
        Handles ==, >=, ~= constraints; extracts pinned versions where available.
        """
        ...
```

**Testing**:
- `Unit: Pipfile.lock with default and develop sections → all deps with correct is_direct flags`
- `Unit: poetry.lock TOML with 10 packages → 10 ParsedDependency with versions`
- `Unit: requirements.txt with pinned versions (==) → exact versions extracted`
- `Unit: requirements.txt with range constraints (>=, ~=) → version set to constraint string, flagged for resolution`
- `Unit: empty Pipfile.lock → empty dependencies list`
- `Fixture: tests/fixtures/manifests/python/poetry.lock`

#### 2.4 — Go, Maven, Cargo, Ruby, NuGet Parsers

**What**: Implement parsers for the remaining five ecosystems.

**Design**:

Go parser (`go.sum`, `go.mod`):
```python
class GoParser(ManifestParser):
    ecosystem = "go"
    manifest_filenames = ["go.sum", "go.mod"]

    def _parse_go_sum(self, file_path: Path) -> ParseResult:
        """Each line: <module> <version> <hash> or <module> <version>/go.mod <hash>
        Deduplicate by module+version (skip /go.mod entries).
        """
        ...

    def _parse_go_mod(self, file_path: Path) -> ParseResult:
        """Parse require() blocks for direct dependencies.
        Indirect deps marked with // indirect comment.
        """
        ...
```

Maven parser (`pom.xml`, `gradle.lockfile`):
```python
class MavenParser(ManifestParser):
    ecosystem = "maven"
    manifest_filenames = ["pom.xml", "gradle.lockfile"]

    def _parse_pom_xml(self, file_path: Path) -> ParseResult:
        """XML parsing of <dependencies> section.
        GroupId:artifactId as name, <version> tag for version.
        Handle property substitution (${project.version}).
        """
        ...

    def _parse_gradle_lockfile(self, file_path: Path) -> ParseResult:
        """Each line: <group>:<artifact>:<version>=<configurations>"""
        ...
```

Cargo parser (`Cargo.lock`):
```python
class CargoParser(ManifestParser):
    ecosystem = "cargo"
    manifest_filenames = ["Cargo.lock"]

    def parse(self, file_path: Path) -> ParseResult:
        """TOML format. [[package]] sections with name, version, source, checksum."""
        ...
```

Ruby parser (`Gemfile.lock`):
```python
class RubyParser(ManifestParser):
    ecosystem = "rubygems"
    manifest_filenames = ["Gemfile.lock"]

    def parse(self, file_path: Path) -> ParseResult:
        """Custom format. GEM section → remote, specs with name (version) indentation.
        Direct deps listed under DEPENDENCIES section.
        """
        ...
```

NuGet parser (`packages.lock.json`):
```python
class NuGetParser(ManifestParser):
    ecosystem = "nuget"
    manifest_filenames = ["packages.lock.json"]

    def parse(self, file_path: Path) -> ParseResult:
        """JSON format with target framework keys → dependency entries with
        resolved version and type ("Direct" | "Transitive").
        """
        ...
```

**Testing**:
- `Unit: go.sum with 20 entries (including /go.mod duplicates) → 10 unique deps`
- `Unit: go.mod with require block → direct deps with is_direct=True, indirect marked`
- `Unit: pom.xml with property substitution → version resolved from properties`
- `Unit: gradle.lockfile with 5 entries → 5 ParsedDependency`
- `Unit: Cargo.lock TOML → all packages extracted with checksum`
- `Unit: Gemfile.lock → direct deps identified from DEPENDENCIES section`
- `Unit: packages.lock.json → Direct and Transitive types mapped to is_direct flag`
- `Fixture: one sample lockfile per ecosystem in tests/fixtures/manifests/`

#### 2.5 — CLI Scan Command (Local Parse Only)

**What**: Implement `dsa scan <path>` CLI command that discovers manifests, parses dependencies, and outputs a dependency table.

**Design**:

```python
# src/dsa/cli/scan.py
import click
from pathlib import Path
from rich.console import Console
from rich.table import Table

@click.command()
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option("--format", "output_format", type=click.Choice(["table", "json"]), default="table")
@click.option("--ecosystem", multiple=True, help="Filter to specific ecosystems")
def scan(path: Path, output_format: str, ecosystem: tuple[str, ...]) -> None:
    """Scan a project directory for dependencies."""
    console = Console()
    service = ManifestParserService()
    # Register all parsers
    for parser_cls in [NpmParser, PythonParser, GoParser, MavenParser, CargoParser, RubyParser, NuGetParser]:
        service.register(parser_cls())

    results = service.discover_and_parse(path)
    if ecosystem:
        results = [r for r in results if r.ecosystem in ecosystem]

    if output_format == "json":
        # Output JSON array of dependencies
        ...
    else:
        # Rich table with columns: Ecosystem, Package, Version, Direct, Depth
        table = Table(title=f"Dependencies found in {path}")
        table.add_column("Ecosystem")
        table.add_column("Package")
        table.add_column("Version")
        table.add_column("Direct")
        table.add_column("Depth")
        for result in results:
            for dep in result.dependencies:
                table.add_row(dep.ecosystem, dep.name, dep.version, str(dep.is_direct), str(dep.depth))
        console.print(table)
```

**Testing**:
- `E2E: dsa scan tests/fixtures/sample-project/ → table with npm + python deps listed`
- `E2E: dsa scan --format json tests/fixtures/sample-project/ → valid JSON array`
- `E2E: dsa scan --ecosystem npm tests/fixtures/sample-project/ → only npm deps shown`
- `E2E: dsa scan /nonexistent → error message, exit code 2`

---

## Phase 3: Vulnerability Data Integration

### Purpose

Connect to OSV, NVD, and GitHub Advisory APIs to match discovered dependencies against known vulnerabilities. Implement CVSS + EPSS + KEV composite risk scoring. After this phase, `dsa scan` reports vulnerabilities with severity and prioritized risk scores — the core detection loop is complete.

### Tasks

#### 3.1 — OSV API Client

**What**: Async HTTP client for the OSV API with batch query support and response caching.

**Design**:

```python
# src/dsa/integrations/osv.py
import httpx
from dataclasses import dataclass
from dsa.core.config import VulnSourceConfig

@dataclass
class OSVVulnerability:
    id: str                     # e.g., "GHSA-xxxx-xxxx-xxxx" or "PYSEC-2025-001"
    summary: str
    details: str | None
    aliases: list[str]          # CVE IDs
    severity: list[dict]        # [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/..."}]
    affected: list[dict]        # version ranges
    references: list[dict]      # URLs
    database_specific: dict | None

class OSVClient:
    """Client for OSV API (https://api.osv.dev)."""

    def __init__(self, config: VulnSourceConfig, cache: Redis | None = None):
        self._base_url = config.osv_base_url
        self._client = httpx.AsyncClient(timeout=30.0)
        self._cache = cache
        self._cache_ttl = 3600  # 1 hour

    async def query_package(self, ecosystem: str, name: str, version: str) -> list[OSVVulnerability]:
        """POST /v1/query with {"package": {"name": name, "ecosystem": ecosystem}, "version": version}"""
        ...

    async def query_batch(self, queries: list[dict]) -> list[list[OSVVulnerability]]:
        """POST /v1/querybatch with {"queries": [...]}
        Batch up to 1000 queries per request. Split larger batches automatically.
        """
        ...

    async def get_vulnerability(self, vuln_id: str) -> OSVVulnerability:
        """GET /v1/vulns/{id}"""
        ...
```

OSV ecosystem mapping:
```python
ECOSYSTEM_MAP = {
    "npm": "npm",
    "pypi": "PyPI",
    "maven": "Maven",
    "go": "Go",
    "cargo": "crates.io",
    "rubygems": "RubyGems",
    "nuget": "NuGet",
}
```

Cache key format: `osv:{ecosystem}:{name}:{version}` with 1-hour TTL. Batch queries use composite keys.

**Testing**:
- `Unit: ECOSYSTEM_MAP covers all 7 supported ecosystems`
- `Integration (mocked): query_package for lodash@4.17.20 → returns known CVE list`
- `Integration (mocked): query_batch with 5 packages → 5 result lists`
- `Integration (mocked): query_batch with 1500 packages → automatically splits into 2 API calls`
- `Unit: cached result returned on second query for same package+version`
- `Integration (mocked): OSV API timeout → raises TimeoutError, no cache entry written`

#### 3.2 — NVD API Client

**What**: Async client for NVD API 2.0 with API key support, rate limiting, and CVSS enrichment.

**Design**:

```python
# src/dsa/integrations/nvd.py
@dataclass
class NVDCVEData:
    cve_id: str
    description: str
    cvss_v3_score: float | None
    cvss_v3_vector: str | None
    cvss_v3_severity: str | None  # CRITICAL, HIGH, MEDIUM, LOW
    cwe_ids: list[str]
    references: list[str]
    published: str                 # ISO date
    last_modified: str

class NVDClient:
    """Client for NVD API 2.0 (https://services.nvd.nist.gov/rest/json/cves/2.0)."""

    def __init__(self, config: VulnSourceConfig, cache: Redis | None = None):
        self._base_url = config.nvd_base_url
        self._api_key = config.nvd_api_key
        self._client = httpx.AsyncClient(timeout=30.0)
        self._cache = cache
        # NVD rate limit: 5 requests/30s without key, 50/30s with key
        self._rate_limit = 50 if self._api_key else 5
        self._rate_window = 30.0

    async def get_cve(self, cve_id: str) -> NVDCVEData | None:
        """GET /rest/json/cves/2.0?cveId={cve_id}
        Rate-limited. Returns None if CVE not found.
        """
        ...

    async def enrich_batch(self, cve_ids: list[str]) -> dict[str, NVDCVEData]:
        """Fetch CVSS data for a batch of CVE IDs, respecting rate limits.
        Returns dict mapping cve_id → NVDCVEData.
        """
        ...
```

**Testing**:
- `Integration (mocked): get_cve for CVE-2021-44228 → returns log4shell data with CVSS 10.0`
- `Integration (mocked): get_cve for nonexistent CVE → returns None`
- `Integration (mocked): enrich_batch with 10 CVEs → respects rate limit, returns all 10`
- `Unit: rate limiter delays requests when limit reached`
- `Unit: API key header sent when configured`

#### 3.3 — EPSS & KEV Data Integration

**What**: Fetch EPSS exploit probability scores and CISA KEV catalog to enrich vulnerability data with real-world exploitability.

**Design**:

```python
# src/dsa/integrations/epss.py
@dataclass
class EPSSScore:
    cve_id: str
    epss: float         # 0.0 - 1.0 probability of exploitation in 30 days
    percentile: float   # 0.0 - 1.0

class EPSSClient:
    """Client for FIRST.org EPSS API."""

    async def get_scores(self, cve_ids: list[str]) -> dict[str, EPSSScore]:
        """GET /data/v1/epss?cve={cve_id1},{cve_id2},...
        Supports batch queries up to 100 CVEs per request.
        """
        ...

# src/dsa/integrations/kev.py
@dataclass
class KEVEntry:
    cve_id: str
    vendor: str
    product: str
    date_added: str
    due_date: str
    short_description: str

class KEVCatalog:
    """Client for CISA Known Exploited Vulnerabilities catalog."""

    def __init__(self, config: VulnSourceConfig, cache: Redis | None = None):
        self._url = config.kev_url
        self._catalog: dict[str, KEVEntry] = {}

    async def refresh(self) -> None:
        """Download full KEV JSON catalog and index by CVE ID.
        Cache for 24 hours. Catalog is ~200KB.
        """
        ...

    def is_kev(self, cve_id: str) -> bool:
        """Check if a CVE is in the KEV catalog."""
        return cve_id in self._catalog

    def get_entry(self, cve_id: str) -> KEVEntry | None:
        return self._catalog.get(cve_id)
```

**Testing**:
- `Integration (mocked): EPSS get_scores for 5 CVEs → returns 5 EPSSScore objects`
- `Integration (mocked): EPSS batch with 150 CVEs → splits into 2 API calls`
- `Unit: KEVCatalog.is_kev returns True for CVE in catalog, False otherwise`
- `Integration (mocked): KEVCatalog.refresh downloads and indexes catalog JSON`
- `Unit: KEVCatalog uses cached data within 24-hour window`

#### 3.4 — Composite Risk Scorer

**What**: Combine CVSS, EPSS, KEV status, and dependency depth into a single composite score (0.0-10.0) for prioritized remediation.

**Design**:

```python
# src/dsa/services/risk_scorer.py
from dataclasses import dataclass

@dataclass
class RiskFactors:
    cvss_score: float | None       # 0.0 - 10.0
    epss_score: float | None       # 0.0 - 1.0
    is_kev: bool                   # True if in CISA KEV catalog
    is_direct: bool                # Direct dependency vs transitive
    is_reachable: bool | None      # None = not analyzed yet
    has_fix: bool                  # Whether a fixed version exists
    dependency_depth: int          # 0 = direct

@dataclass
class CompositeScore:
    score: float                   # 0.0 - 10.0 (higher = more urgent)
    severity: str                  # critical, high, medium, low
    explanation: str               # Human-readable explanation of score factors

class RiskScorer:
    """Calculates composite risk scores combining multiple threat signals.

    Scoring formula:
        base = cvss_score (0-10)
        epss_boost = epss_score * 2.0  (max +2.0)
        kev_boost = 2.0 if is_kev else 0.0
        depth_penalty = -0.5 * min(depth, 4)  (transitive deps penalized)
        reachability = -3.0 if is_reachable == False else 0.0
        fix_boost = 0.5 if has_fix else 0.0  (actionable findings boosted)

        composite = clamp(base + epss_boost + kev_boost + depth_penalty + reachability + fix_boost, 0.0, 10.0)

    Severity bands: critical >= 9.0, high >= 7.0, medium >= 4.0, low < 4.0
    """

    def score(self, factors: RiskFactors) -> CompositeScore:
        ...
```

**Testing**:
- `Unit: CVE with CVSS 10.0 + EPSS 0.95 + KEV=True → composite score 10.0 (clamped), severity "critical"`
- `Unit: CVE with CVSS 5.0 + EPSS 0.01 + KEV=False + depth=3 → score ~3.5, severity "low"`
- `Unit: CVE with CVSS 7.5 + is_reachable=False → score reduced by 3.0, severity drops`
- `Unit: CVE with CVSS 6.0 + has_fix=True → +0.5 boost for actionability`
- `Unit: all scores clamped to 0.0-10.0 range`
- `Unit: explanation string includes all active factors`
- `Unit: missing CVSS (None) uses default base of 5.0`
- `Unit: missing EPSS (None) uses default of 0.0 (no boost)`

#### 3.5 — Vulnerability Matching Service

**What**: Orchestrate the full vulnerability matching pipeline: take parsed dependencies, query all vulnerability sources, enrich with EPSS/KEV, compute composite scores, and persist findings.

**Design**:

```python
# src/dsa/services/vuln_matcher.py
class VulnMatcherService:
    """Matches dependencies against vulnerability databases and scores findings."""

    def __init__(
        self,
        osv: OSVClient,
        nvd: NVDClient,
        epss: EPSSClient,
        kev: KEVCatalog,
        scorer: RiskScorer,
        db_session: AsyncSession,
    ):
        ...

    async def match_dependencies(
        self, scan_id: uuid.UUID, dependencies: list[ParsedDependency]
    ) -> list[Finding]:
        """Full matching pipeline:
        1. Batch-query OSV for all dependencies
        2. Collect unique CVE IDs from OSV results
        3. Enrich with NVD CVSS data
        4. Fetch EPSS scores for all CVEs
        5. Check KEV catalog for all CVEs
        6. Compute composite scores
        7. Persist Vulnerability + Finding records
        8. Return findings sorted by composite_score DESC
        """
        ...
```

**Testing**:
- `Integration (mocked APIs): 10 deps with 3 having known CVEs → 3 Findings created`
- `Integration (mocked APIs): finding with KEV hit → composite score includes KEV boost`
- `Integration (mocked APIs): finding with EPSS 0.9 → composite score includes EPSS boost`
- `Integration (mocked APIs): findings returned sorted by composite_score descending`
- `Integration (mocked APIs): duplicate CVE across two deps → single Vulnerability record, two Findings`
- `Unit: dependencies with no vulnerabilities → empty findings list, no errors`

#### 3.6 — Scan Orchestrator & Updated CLI

**What**: Wire the full scan pipeline (parse → match → score → output) into both the CLI and API.

**Design**:

```python
# src/dsa/services/scanner.py
class ScannerService:
    """Orchestrates the complete scan workflow."""

    async def execute_scan(
        self,
        project_path: Path,
        scan_trigger: ScanTrigger = ScanTrigger.CLI,
        ecosystems: list[str] | None = None,
    ) -> Scan:
        """
        1. Create Scan record (status=PENDING)
        2. Discover and parse manifests
        3. Persist Dependency records
        4. Match dependencies against vulnerability databases
        5. Update Scan record (status=COMPLETED, summary={...})
        6. Return completed Scan with findings
        """
        ...
```

CLI output now includes vulnerability findings with composite scores:
```
$ dsa scan ./my-project

Dependencies: 142 (7 ecosystems)
Vulnerabilities: 12 (3 critical, 4 high, 3 medium, 2 low)

┌──────────┬────────────────────┬──────────┬─────────────┬──────┬──────┬───────┐
│ Severity │ Package            │ Version  │ CVE         │ CVSS │ EPSS │ Score │
├──────────┼────────────────────┼──────────┼─────────────┼──────┼──────┼───────┤
│ CRITICAL │ log4j-core         │ 2.14.1   │ CVE-2021-44 │ 10.0 │ 0.97 │ 10.0  │
│ HIGH     │ express            │ 4.17.1   │ CVE-2024-29 │ 7.5  │ 0.45 │  8.2  │
│ ...      │ ...                │ ...      │ ...         │ ...  │ ...  │  ...  │
└──────────┴────────────────────┴──────────┴─────────────┴──────┴──────┴───────┘
```

**Testing**:
- `E2E: dsa scan tests/fixtures/sample-project/ → table includes vulnerability findings`
- `E2E: dsa scan --format json → JSON output includes findings array with composite scores`
- `Integration: ScannerService creates Scan record and transitions through PENDING → IN_PROGRESS → COMPLETED`
- `Integration: ScannerService handles API failures gracefully — scan completes with partial results`
- `Unit: scan summary JSON includes correct counts by severity`

---

## Phase 4: SBOM Generation

### Purpose

Generate Software Bills of Materials in CycloneDX 1.5 and SPDX 2.3 formats, satisfying EU CRA, NTIA, and federal procurement requirements. After this phase, users can export SBOMs alongside vulnerability reports, meeting compliance obligations.

### Tasks

#### 4.1 — CycloneDX 1.5 Generator

**What**: Generate CycloneDX 1.5 SBOM from scan results, including component inventory, vulnerability data, and dependency graph.

**Design**:

```python
# src/dsa/services/sbom_generator.py
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.vulnerability import Vulnerability as CDXVuln
from cyclonedx.output.json import JsonV1Dot5

class SBOMGenerator:
    """Generates SBOMs in CycloneDX and SPDX formats."""

    def generate_cyclonedx(
        self, scan: Scan, dependencies: list[Dependency], findings: list[Finding]
    ) -> str:
        """Generate CycloneDX 1.5 JSON SBOM.

        Structure:
        - bomFormat: "CycloneDX"
        - specVersion: "1.5"
        - components[]: each dependency as a Component
        - vulnerabilities[]: each finding with composite score
        - dependencies[]: dependency graph (direct → transitive relationships)
        - metadata: tool info, timestamp, component (the scanned project)
        """
        bom = Bom()
        bom.metadata.component = Component(
            name=scan.project.name,
            type=ComponentType.APPLICATION,
        )
        for dep in dependencies:
            component = Component(
                name=dep.name,
                version=dep.version,
                type=ComponentType.LIBRARY,
                purl=self._to_purl(dep),  # pkg:npm/express@4.21.0
            )
            bom.components.add(component)
        # Add vulnerabilities linked to components
        ...
        output = JsonV1Dot5(bom)
        return output.output_as_string()

    def _to_purl(self, dep: Dependency) -> str:
        """Convert dependency to Package URL (PURL) format.
        npm → pkg:npm/express@4.21.0
        pypi → pkg:pypi/requests@2.31.0
        maven → pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1
        """
        ...
```

**Testing**:
- `Unit: CycloneDX output validates against CycloneDX 1.5 JSON schema`
- `Unit: 10 dependencies → 10 components in SBOM`
- `Unit: PURL generation correct for all 7 ecosystems`
- `Unit: vulnerabilities section populated from findings with CVE IDs`
- `Unit: dependency graph section reflects direct → transitive relationships`
- `Fixture: tests/fixtures/expected-sbom-cyclonedx.json for golden-file comparison`

#### 4.2 — SPDX 2.3 Generator

**What**: Generate SPDX 2.3 SBOM for license compliance and NTIA minimum elements.

**Design**:

```python
from spdx_tools.spdx.model import Document, Package, Relationship, RelationshipType

class SBOMGenerator:
    # ... (continued from 4.1)

    def generate_spdx(
        self, scan: Scan, dependencies: list[Dependency], findings: list[Finding]
    ) -> str:
        """Generate SPDX 2.3 JSON SBOM.

        NTIA minimum elements:
        - Supplier name
        - Component name + version
        - Unique identifier (PURL)
        - Dependency relationships
        - Author of SBOM data
        - Timestamp
        """
        doc = Document(
            spdx_version="SPDX-2.3",
            data_license="CC0-1.0",
            name=f"{scan.project.name}-sbom",
            document_namespace=f"https://dsa.dev/sbom/{scan.id}",
        )
        # Create Package for each dependency
        for dep in dependencies:
            pkg = Package(
                name=dep.name,
                spdx_id=f"SPDXRef-{self._safe_id(dep)}",
                version=dep.version,
                download_location="NOASSERTION",
                external_references=[
                    ExternalPackageRef(
                        category=ExternalPackageRefCategory.PACKAGE_MANAGER,
                        reference_type="purl",
                        locator=self._to_purl(dep),
                    )
                ],
            )
            doc.packages.append(pkg)
        # Add DEPENDS_ON relationships
        ...
        return json.dumps(document_to_dict(doc), indent=2)
```

**Testing**:
- `Unit: SPDX output validates against SPDX 2.3 JSON schema`
- `Unit: all NTIA minimum elements present (supplier, name, version, identifier, relationships, author, timestamp)`
- `Unit: SPDX document namespace is unique per scan`
- `Unit: dependency relationships correctly encoded as DEPENDS_ON`

#### 4.3 — SBOM CLI & API Endpoints

**What**: Add `dsa sbom` CLI command and `/api/scans/{id}/sbom` endpoint.

**Design**:

```python
# CLI
@click.command()
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option("--format", "sbom_format", type=click.Choice(["cyclonedx", "spdx"]), default="cyclonedx")
@click.option("--output", "-o", type=click.Path(path_type=Path), help="Output file path")
def sbom(path: Path, sbom_format: str, output: Path | None) -> None:
    """Generate an SBOM for a project directory."""
    ...

# API
@router.get("/scans/{scan_id}/sbom")
async def get_sbom(
    scan_id: uuid.UUID,
    format: Literal["cyclonedx", "spdx"] = "cyclonedx",
) -> Response:
    """Return SBOM for a completed scan.
    Content-Type: application/json for both formats.
    Content-Disposition: attachment with appropriate filename.
    """
    ...
```

**Testing**:
- `E2E: dsa sbom tests/fixtures/sample-project/ → CycloneDX JSON written to stdout`
- `E2E: dsa sbom --format spdx -o sbom.json tests/fixtures/sample-project/ → SPDX file created`
- `Integration: GET /scans/{id}/sbom?format=cyclonedx → 200 with CycloneDX JSON body`
- `Integration: GET /scans/{id}/sbom for non-existent scan → 404`

---

## Phase 5: SARIF Output & CI/CD Integration

### Purpose

Produce SARIF 2.1.0 output for upload to GitHub Advanced Security and provide CI/CD exit code conventions, enabling integration with automated pipelines. After this phase, teams can add `dsa` to their CI/CD and get findings in their existing security tooling.

### Tasks

#### 5.1 — SARIF 2.1.0 Output Formatter

**What**: Format scan findings as SARIF 2.1.0 for GitHub Advanced Security, VS Code SARIF Viewer, and other consumers.

**Design**:

```python
# src/dsa/cli/output.py (new section)
from sarif_om import SarifLog, Run, Tool, ToolComponent, Result, Message, Location

class SARIFFormatter:
    """Formats findings as SARIF 2.1.0."""

    def format(self, scan: Scan, findings: list[Finding]) -> dict:
        """Generate SARIF 2.1.0 JSON structure.

        Structure per SARIF spec:
        {
          "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
          "version": "2.1.0",
          "runs": [{
            "tool": { "driver": { "name": "dsa", "version": "...", "rules": [...] } },
            "results": [
              {
                "ruleId": "CVE-2021-44228",
                "level": "error",           # error/warning/note mapped from severity
                "message": { "text": "..." },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "package-lock.json" } } }],
                "properties": {
                  "compositeScore": 10.0,
                  "epssScore": 0.97,
                  "isKev": true,
                  "fixVersion": "2.17.0"
                }
              }
            ]
          }]
        }

        Severity mapping:
          critical/high → level: "error"
          medium → level: "warning"
          low → level: "note"
        """
        ...
```

**Testing**:
- `Unit: SARIF output validates against SARIF 2.1.0 JSON schema`
- `Unit: critical/high findings mapped to SARIF level "error"`
- `Unit: medium findings mapped to "warning", low to "note"`
- `Unit: each finding has ruleId matching CVE/advisory ID`
- `Unit: physicalLocation references the manifest file path`
- `Unit: properties include compositeScore, epssScore, isKev`

#### 5.2 — CI/CD Exit Codes & Gate Thresholds

**What**: Implement configurable pass/fail exit codes for CI/CD pipeline gates.

**Design**:

```python
# Exit code conventions:
# 0 = scan completed, no findings above threshold
# 1 = scan completed, findings above threshold (fail the gate)
# 2 = scan error (network, parse, config failure)

@click.command()
@click.argument("path", type=click.Path(exists=True, path_type=Path))
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low"]), default="high",
              help="Minimum severity to fail the CI gate")
@click.option("--max-score", type=float, default=None,
              help="Fail if any finding has composite score above this threshold")
@click.option("--format", "output_format",
              type=click.Choice(["table", "json", "sarif"]), default="table")
@click.option("--sarif-output", type=click.Path(path_type=Path),
              help="Write SARIF output to file (in addition to stdout)")
def scan(path, fail_on, max_score, output_format, sarif_output):
    ...
    # After scan completes:
    exit_code = 0
    if any(f.severity_meets_threshold(fail_on) for f in findings):
        exit_code = 1
    if max_score and any(f.composite_score > max_score for f in findings):
        exit_code = 1
    sys.exit(exit_code)
```

GitHub Actions usage example:
```yaml
- name: Dependency Security Audit
  run: |
    dsa scan . --format sarif --sarif-output results.sarif --fail-on high
- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

**Testing**:
- `E2E: scan with no vulns above threshold → exit code 0`
- `E2E: scan with critical vuln + --fail-on high → exit code 1`
- `E2E: scan with medium vulns + --fail-on critical → exit code 0`
- `E2E: scan with max-score 7.0 and finding at 8.5 → exit code 1`
- `E2E: --sarif-output writes SARIF file AND prints table to stdout`
- `E2E: scan failure (bad path) → exit code 2`

#### 5.3 — API Scan Endpoints

**What**: RESTful API for triggering scans, retrieving results, and listing vulnerabilities.

**Design**:

```python
# src/dsa/api/routes/scans.py
from fastapi import APIRouter, BackgroundTasks

router = APIRouter(prefix="/api/v1", tags=["scans"])

class ScanRequest(BaseModel):
    project_id: uuid.UUID
    commit_sha: str | None = None
    branch: str | None = None
    ecosystems: list[str] | None = None

class ScanResponse(BaseModel):
    id: uuid.UUID
    status: ScanStatus
    trigger: ScanTrigger
    created_at: datetime
    summary: dict | None

class FindingResponse(BaseModel):
    id: uuid.UUID
    package_name: str
    package_version: str
    ecosystem: str
    cve_id: str | None
    cvss_score: float | None
    epss_score: float | None
    is_kev: bool
    composite_score: float
    severity: str
    recommended_fix_version: str | None
    is_reachable: bool | None

@router.post("/scans", response_model=ScanResponse, status_code=201)
async def create_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Create a new scan. Scan executes asynchronously via Celery."""
    ...

@router.get("/scans/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: uuid.UUID):
    ...

@router.get("/scans/{scan_id}/findings", response_model=list[FindingResponse])
async def get_findings(
    scan_id: uuid.UUID,
    severity: str | None = None,
    min_score: float | None = None,
    limit: int = 100,
    offset: int = 0,
):
    """List findings for a scan with filtering and pagination."""
    ...
```

**Testing**:
- `Integration: POST /api/v1/scans → 201 with scan ID, status PENDING`
- `Integration: GET /api/v1/scans/{id} → 200 with scan details`
- `Integration: GET /api/v1/scans/{id}/findings → 200 with sorted findings list`
- `Integration: GET /api/v1/scans/{id}/findings?severity=critical → only critical findings`
- `Integration: GET /api/v1/scans/{id}/findings?min_score=7.0 → only high-score findings`
- `Integration: GET /scans/nonexistent → 404`

---

## Phase 6: VCS Integration & Fix PR Generation

### Purpose

Connect to GitHub, GitLab, and Bitbucket to receive webhooks, decorate PRs with vulnerability findings, and generate automated fix PRs for version-bump remediations. After this phase, the auditor operates as a continuous monitoring system triggered by code changes.

### Tasks

#### 6.1 — Webhook Receivers

**What**: HTTP endpoints that receive push/PR events from GitHub, GitLab, and Bitbucket and trigger scans.

**Design**:

```python
# src/dsa/api/routes/webhooks.py
import hmac
import hashlib

router = APIRouter(prefix="/api/v1/webhooks", tags=["webhooks"])

@router.post("/github")
async def github_webhook(request: Request, background_tasks: BackgroundTasks):
    """Handle GitHub webhook events.

    Verification: HMAC-SHA256 of request body with project webhook_secret.
    Header: X-Hub-Signature-256
    Events handled:
      - push: trigger scan for the pushed branch
      - pull_request (opened, synchronize): trigger scan for PR head commit
    """
    signature = request.headers.get("X-Hub-Signature-256")
    body = await request.body()
    event = request.headers.get("X-GitHub-Event")
    # Verify signature
    if not verify_github_signature(body, signature, project.webhook_secret):
        raise HTTPException(status_code=401, detail="Invalid signature")
    # Dispatch based on event type
    if event == "push":
        background_tasks.add_task(trigger_scan, project_id, commit_sha, branch)
    elif event == "pull_request":
        action = payload.get("action")
        if action in ("opened", "synchronize"):
            background_tasks.add_task(trigger_pr_scan, project_id, pr_number, head_sha)
    return {"status": "accepted"}

@router.post("/gitlab")
async def gitlab_webhook(request: Request, background_tasks: BackgroundTasks):
    """Handle GitLab webhook events.
    Verification: X-Gitlab-Token header matches webhook_secret.
    Events: Push Hook, Merge Request Hook.
    """
    ...

@router.post("/bitbucket")
async def bitbucket_webhook(request: Request, background_tasks: BackgroundTasks):
    """Handle Bitbucket webhook events.
    Verification: HMAC-SHA256 via X-Hub-Signature header.
    Events: repo:push, pullrequest:created, pullrequest:updated.
    """
    ...
```

**Testing**:
- `Integration (mocked): GitHub push event with valid signature → scan triggered, 200 returned`
- `Integration (mocked): GitHub push event with invalid signature → 401, no scan triggered`
- `Integration (mocked): GitHub pull_request opened event → PR scan triggered`
- `Integration (mocked): GitHub ping event → 200, no scan triggered`
- `Integration (mocked): GitLab push hook with valid token → scan triggered`
- `Integration (mocked): Bitbucket repo:push with valid signature → scan triggered`

#### 6.2 — PR Decoration (Inline Comments)

**What**: Post scan findings as inline comments on PRs and as a summary comment.

**Design**:

```python
# src/dsa/integrations/github.py
from github import Github, GithubIntegration

class GitHubIntegrationService:
    """GitHub PR decoration and fix PR creation."""

    def __init__(self, token: str):
        self._github = Github(token)

    async def decorate_pr(
        self,
        repo_full_name: str,     # "owner/repo"
        pr_number: int,
        findings: list[Finding],
    ) -> None:
        """Post findings as PR review comments.

        Summary comment format:
        ## Dependency Security Audit Results
        | Severity | Count |
        |----------|-------|
        | Critical | 2     |
        | High     | 5     |
        ...

        Top 5 findings listed with CVE, package, score, and fix version.
        Full report link to API.

        Inline comments on manifest files where vulnerable deps are declared.
        """
        ...

    async def create_fix_pr(
        self,
        repo_full_name: str,
        base_branch: str,
        dependency: Dependency,
        fix_version: str,
        vulnerability: Vulnerability,
    ) -> str:
        """Create a branch and PR that bumps the vulnerable dep to fix_version.

        Branch naming: dsa/fix/{cve_id}/{package_name}
        PR title: "fix(deps): bump {package} from {version} to {fix_version} ({cve_id})"
        PR body includes: CVE details, CVSS/EPSS scores, changelog link, breaking change warnings.

        Steps:
        1. Create branch from base_branch
        2. Read manifest file (package.json, requirements.txt, etc.)
        3. Update version constraint to fix_version
        4. Commit and push
        5. Create PR
        6. Return PR URL
        """
        ...
```

Equivalent classes for GitLab (`python-gitlab`) and Bitbucket (`atlassian-python-api`).

**Testing**:
- `Integration (mocked GitHub API): decorate_pr posts summary comment with correct severity counts`
- `Integration (mocked GitHub API): decorate_pr posts inline comment on package-lock.json line`
- `Integration (mocked GitHub API): create_fix_pr creates branch, commits version bump, opens PR`
- `Integration (mocked GitHub API): create_fix_pr returns PR URL`
- `Unit: PR branch name follows convention dsa/fix/{cve}/{pkg}`
- `Unit: PR body includes CVE details, scores, and fix version`

#### 6.3 — Fix PR Generation Service

**What**: Orchestrate fix PR creation for all fixable vulnerabilities found in a scan.

**Design**:

```python
# src/dsa/services/fix_generator.py
class FixGeneratorService:
    """Generates fix PRs for vulnerabilities with known fix versions."""

    def __init__(
        self,
        github: GitHubIntegrationService | None,
        gitlab: GitLabIntegrationService | None,
        bitbucket: BitbucketIntegrationService | None,
    ):
        ...

    async def generate_fixes(
        self,
        scan: Scan,
        findings: list[Finding],
        max_prs: int = 10,         # Limit to avoid PR spam
        auto_merge_threshold: float = 3.0,  # Suggest auto-merge for low-risk fixes
    ) -> list[FixPR]:
        """For each finding with a recommended_fix_version:
        1. Check if a fix PR already exists for this dep+version
        2. Create a version-bump PR on the appropriate VCS platform
        3. Persist FixPR record
        4. Findings are processed in composite_score DESC order (most urgent first)
        """
        ...
```

```python
# src/dsa/models/fix_pr.py
class FixPRStatus(str, enum.Enum):
    PENDING = "pending"
    CREATED = "created"
    MERGED = "merged"
    CLOSED = "closed"
    FAILED = "failed"

class FixPR(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "fix_prs"

    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"))
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id"))
    vcs_provider: Mapped[VCSProvider]
    pr_url: Mapped[str | None] = mapped_column(String(2048))
    pr_number: Mapped[int | None]
    branch_name: Mapped[str] = mapped_column(String(255))
    status: Mapped[FixPRStatus] = mapped_column(SAEnum(FixPRStatus), default=FixPRStatus.PENDING)
    from_version: Mapped[str] = mapped_column(String(100))
    to_version: Mapped[str] = mapped_column(String(100))
```

**Testing**:
- `Integration (mocked): generate_fixes with 5 fixable findings → 5 FixPR records created`
- `Integration (mocked): generate_fixes skips findings without fix_version`
- `Integration (mocked): generate_fixes respects max_prs limit`
- `Integration (mocked): duplicate fix for same dep+version → skipped`
- `Unit: FixPR status transitions: PENDING → CREATED, CREATED → MERGED`

---

## Phase 7: Policy Engine

### Purpose

Implement configurable security policies that organizations can use to enforce dependency rules: blocked packages, allowed licenses, maximum CVE age, required fix timelines. After this phase, teams can codify their security posture and get automated enforcement.

### Tasks

#### 7.1 — Policy Data Model & Configuration

**What**: Define the policy schema and configuration format.

**Design**:

```python
# src/dsa/models/policy.py
class PolicyType(str, enum.Enum):
    LICENSE_ALLOW = "license_allow"
    LICENSE_BLOCK = "license_block"
    PACKAGE_BLOCK = "package_block"
    SEVERITY_THRESHOLD = "severity_threshold"
    SCORE_THRESHOLD = "score_threshold"
    MAX_CVE_AGE_DAYS = "max_cve_age_days"
    REQUIRE_FIX_WITHIN_DAYS = "require_fix_within_days"
    ECOSYSTEM_RESTRICT = "ecosystem_restrict"

class Policy(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "policies"

    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    policy_type: Mapped[PolicyType] = mapped_column(SAEnum(PolicyType))
    config: Mapped[dict] = mapped_column(JSON)
    # e.g., {"blocked_licenses": ["GPL-3.0", "AGPL-3.0"]}
    # e.g., {"blocked_packages": [{"ecosystem": "npm", "name": "event-stream"}]}
    # e.g., {"max_severity": "medium"}
    # e.g., {"max_score": 7.0}
    enabled: Mapped[bool] = mapped_column(default=True)
    project_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("projects.id"))
    # None = global policy; set = project-specific

class PolicyViolation(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "policy_violations"

    policy_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("policies.id"))
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id"))
    finding_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("findings.id"))
    dependency_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("dependencies.id"))
    message: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20))
```

YAML policy configuration file (`dsa-policy.yml`):
```yaml
policies:
  - name: "Block GPL dependencies"
    type: license_block
    config:
      blocked_licenses: ["GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0-only"]

  - name: "Block known-malicious packages"
    type: package_block
    config:
      blocked_packages:
        - ecosystem: npm
          name: event-stream
        - ecosystem: pypi
          name: ctx

  - name: "Fail on critical vulnerabilities"
    type: severity_threshold
    config:
      max_severity: high  # Allow up to high; block critical

  - name: "Fix KEV vulns within 14 days"
    type: require_fix_within_days
    config:
      days: 14
      condition: is_kev
```

**Testing**:
- `Unit: all PolicyType enum values have corresponding config schemas`
- `Unit: Policy model accepts valid config for each policy type`
- `Unit: YAML policy file parses into list of Policy objects`
- `Unit: invalid policy type → ValidationError`
- `Unit: PolicyViolation links to correct policy, scan, and finding`

#### 7.2 — Policy Evaluation Engine

**What**: Evaluate all active policies against scan findings and produce violations.

**Design**:

```python
# src/dsa/services/policy_engine.py
class PolicyEngine:
    """Evaluates policies against scan results."""

    def evaluate(
        self,
        policies: list[Policy],
        findings: list[Finding],
        dependencies: list[Dependency],
    ) -> list[PolicyViolation]:
        """Evaluate all enabled policies against findings and dependencies.

        Evaluation order:
        1. Package block policies (immediate fail, no scan needed)
        2. License policies (requires license data on dependencies)
        3. Severity/score threshold policies (evaluated per finding)
        4. Time-based policies (require CVE publication dates)

        Each violation includes a human-readable message explaining why
        the policy was violated and what action to take.
        """
        violations = []
        for policy in policies:
            if not policy.enabled:
                continue
            handler = self._handlers[policy.policy_type]
            violations.extend(handler(policy, findings, dependencies))
        return violations

    def _evaluate_package_block(self, policy, findings, deps) -> list[PolicyViolation]:
        """Check if any dependency matches blocked package list."""
        ...

    def _evaluate_severity_threshold(self, policy, findings, deps) -> list[PolicyViolation]:
        """Check if any finding exceeds the max allowed severity."""
        ...

    def _evaluate_score_threshold(self, policy, findings, deps) -> list[PolicyViolation]:
        """Check if any finding's composite score exceeds the threshold."""
        ...
```

**Testing**:
- `Unit: blocked package found → PolicyViolation with package name and ecosystem in message`
- `Unit: critical finding with max_severity=high → violation`
- `Unit: high finding with max_severity=high → no violation (threshold is inclusive)`
- `Unit: composite_score 8.5 with max_score 7.0 → violation`
- `Unit: disabled policy → no violations generated`
- `Unit: project-specific policy only applies to matching project`
- `Unit: KEV vuln older than 14 days with require_fix_within_days=14 → violation`

#### 7.3 — Policy CLI & API

**What**: CLI commands and API endpoints for policy management and enforcement.

**Design**:

```python
# CLI
@click.group()
def policy():
    """Manage security policies."""

@policy.command()
@click.argument("policy_file", type=click.Path(exists=True, path_type=Path))
def load(policy_file: Path):
    """Load policies from a YAML file."""
    ...

@policy.command()
def list_policies():
    """List all active policies."""
    ...

# API
@router.get("/api/v1/policies", response_model=list[PolicyResponse])
async def list_policies(project_id: uuid.UUID | None = None):
    ...

@router.post("/api/v1/policies", response_model=PolicyResponse, status_code=201)
async def create_policy(request: PolicyCreateRequest):
    ...

@router.get("/api/v1/scans/{scan_id}/violations", response_model=list[PolicyViolationResponse])
async def get_violations(scan_id: uuid.UUID):
    ...
```

CLI scan command extended with `--policy` flag:
```bash
dsa scan ./my-project --policy dsa-policy.yml --fail-on-violation
```

**Testing**:
- `E2E: dsa policy load policy.yml → policies persisted, confirmation printed`
- `E2E: dsa scan --policy policy.yml --fail-on-violation → exit code 1 if violations found`
- `Integration: POST /api/v1/policies → 201 with policy ID`
- `Integration: GET /api/v1/scans/{id}/violations → list of violations`

---

## Phase 8: Call-Graph Reachability Analysis

### Purpose

Implement the core differentiating feature: LLM-assisted call-graph construction to determine whether vulnerable code in a dependency is actually reachable from the application's entry points. This suppresses 90%+ of false-positive findings, matching what commercial tools like Endor Labs charge premium pricing for. After this phase, findings include reachability status and evidence.

### Tasks

#### 8.1 — Tree-sitter AST Parsing Infrastructure

**What**: Build the multi-language AST parsing layer using tree-sitter to extract function definitions, call sites, and import graphs.

**Design**:

```python
# src/dsa/services/reachability.py
from dataclasses import dataclass, field
from tree_sitter import Language, Parser

@dataclass
class FunctionNode:
    name: str
    qualified_name: str     # e.g., "express.Router.get"
    file_path: str
    start_line: int
    end_line: int
    calls: list[str] = field(default_factory=list)       # qualified names of called functions
    imports: list[str] = field(default_factory=list)      # imported modules/packages

@dataclass
class CallGraph:
    functions: dict[str, FunctionNode]       # qualified_name → FunctionNode
    entry_points: list[str]                  # application entry point qualified names
    edges: list[tuple[str, str]]             # (caller, callee) pairs

class ASTExtractor:
    """Extracts function definitions, call sites, and imports from source code."""

    SUPPORTED_LANGUAGES = {
        "python": "tree-sitter-python",
        "javascript": "tree-sitter-javascript",
        "typescript": "tree-sitter-typescript",
        "java": "tree-sitter-java",
        "go": "tree-sitter-go",
        "rust": "tree-sitter-rust",
        "ruby": "tree-sitter-ruby",
    }

    def __init__(self):
        self._parsers: dict[str, Parser] = {}
        # Initialize tree-sitter parsers for each language

    def extract_call_graph(self, project_path: Path, language: str) -> CallGraph:
        """Walk project source files and build a call graph.

        Steps:
        1. Discover source files by extension
        2. Parse each file into AST
        3. Extract function definitions (name, location)
        4. Extract call sites (function invocations, method calls)
        5. Extract imports (to resolve qualified names)
        6. Build edges between callers and callees
        7. Identify entry points (main(), app factory, route handlers)
        """
        ...

    def _detect_entry_points(self, functions: dict, language: str) -> list[str]:
        """Heuristic entry point detection:
        Python: if __name__ == "__main__", @app.route, @router.get, def main()
        JavaScript: module.exports, export default, express().listen()
        Go: func main(), func init()
        Java: public static void main(String[])
        """
        ...
```

**Testing**:
- `Unit: Python AST extraction from 3-file project → correct function definitions`
- `Unit: Python call graph includes edges from caller to imported function`
- `Unit: JavaScript AST extraction handles require() and import ... from`
- `Unit: entry point detection finds @app.route handlers in Flask project`
- `Unit: entry point detection finds func main() in Go project`
- `Fixture: tests/fixtures/call_graphs/python_project/ with 3 interconnected modules`
- `Fixture: tests/fixtures/call_graphs/js_project/ with require/import patterns`

#### 8.2 — LLM-Assisted Reachability Reasoning

**What**: Use LLM to analyze whether a specific vulnerable function in a dependency is reachable from the application's call graph.

**Design**:

```python
# src/dsa/services/reachability.py (continued)
class ReachabilityAnalyzer:
    """Determines whether vulnerable dependency code is reachable."""

    def __init__(self, ast_extractor: ASTExtractor, llm_client: LLMClient):
        self._ast = ast_extractor
        self._llm = llm_client

    async def analyze(
        self,
        project_path: Path,
        dependency: Dependency,
        vulnerability: Vulnerability,
        call_graph: CallGraph,
    ) -> ReachabilityResult:
        """Determine if the vulnerable function is reachable.

        Steps:
        1. From vulnerability data, identify the affected function/module
           (from OSV advisory, CVE description, or patch diff)
        2. Check if the dependency is imported in the project source
        3. If imported, trace the call graph from entry points to the import
        4. If call graph is ambiguous (dynamic dispatch, reflection, callbacks),
           use LLM to reason about reachability with code context
        5. Return verdict: REACHABLE, NOT_REACHABLE, or UNKNOWN with evidence
        """
        ...

    async def _llm_reachability_check(
        self,
        code_context: str,
        vuln_function: str,
        call_chain: list[str],
    ) -> tuple[str, str]:
        """Ask LLM to analyze whether the vulnerable function is reachable.

        System prompt:
        "You are a security engineer analyzing code reachability.
        Given the following code context and call chain, determine whether
        the vulnerable function {vuln_function} can be invoked from the
        application's entry points.

        Respond with:
        - VERDICT: REACHABLE | NOT_REACHABLE | UNKNOWN
        - EVIDENCE: A 1-3 sentence explanation with specific code references."

        User prompt includes:
        - The call chain from entry point to dependency import
        - The vulnerable function signature
        - The surrounding code context (up to 2000 tokens)
        """
        ...

@dataclass
class ReachabilityResult:
    verdict: str           # "reachable", "not_reachable", "unknown"
    confidence: float      # 0.0 - 1.0
    evidence: str          # Human-readable explanation
    call_chain: list[str] | None  # Entry point → ... → vulnerable function
```

**Testing**:
- `Unit: dependency not imported in project → verdict "not_reachable" without LLM call`
- `Integration (mocked LLM): imported but not called → LLM confirms "not_reachable"`
- `Integration (mocked LLM): imported and called on hot path → LLM confirms "reachable"`
- `Integration (mocked LLM): dynamic dispatch / reflection → verdict "unknown"`
- `Unit: LLM response parsing handles all three verdicts`
- `Unit: confidence score reflects call graph depth and LLM certainty`
- `Integration (mocked LLM): reachability result updates Finding.is_reachable and composite score`

#### 8.3 — Reachability Integration with Scanner

**What**: Wire reachability analysis into the scan pipeline as an optional enrichment step.

**Design**:

```python
# Extended ScannerService
class ScannerService:
    async def execute_scan(self, ..., enable_reachability: bool = False):
        """
        ...existing steps...
        6. If enable_reachability:
           a. Build call graph for project source
           b. For each finding with composite_score > 4.0 (skip low-priority):
              - Run reachability analysis
              - Update finding.is_reachable and finding.reachability_evidence
              - Recompute composite_score (not_reachable → -3.0 penalty)
           c. Re-sort findings by updated composite_score
        """
        ...
```

CLI flag:
```bash
dsa scan ./my-project --reachability          # Enable reachability analysis
dsa scan ./my-project --reachability --language python  # Hint the primary language
```

**Testing**:
- `E2E: dsa scan --reachability → findings include is_reachable field`
- `E2E: unreachable findings have reduced composite scores`
- `Integration: reachability analysis only runs for findings above score threshold`
- `Integration: reachability failures (parse errors) → finding marked as "unknown", scan completes`

---

## Phase 9: AI-Powered Fix PR Generation

### Purpose

Upgrade fix PR generation from simple version bumps to intelligent code modifications. When a dependency fix involves API changes, breaking changes, or configuration updates, the LLM analyzes the changelog and generates the actual code modifications needed. This goes beyond what Dependabot/Renovate can do.

### Tasks

#### 9.1 — Changelog Analysis & Breaking Change Detection

**What**: Analyze dependency changelogs between vulnerable and fixed versions to identify breaking changes.

**Design**:

```python
# src/dsa/services/fix_generator.py (extended)
@dataclass
class ChangelogAnalysis:
    from_version: str
    to_version: str
    breaking_changes: list[str]       # List of breaking change descriptions
    api_changes: list[APIChange]      # Renamed/removed/changed functions/methods
    migration_steps: list[str]        # Ordered steps to migrate
    risk_level: str                   # "safe" (version bump only) | "minor" | "major"

@dataclass
class APIChange:
    change_type: str         # "renamed", "removed", "parameter_changed", "return_type_changed"
    old_signature: str       # e.g., "express.json(options)"
    new_signature: str | None  # None if removed
    migration_hint: str      # How to adapt

class ChangelogAnalyzer:
    """Analyzes dependency changelogs for breaking changes."""

    async def analyze(
        self,
        ecosystem: str,
        package_name: str,
        from_version: str,
        to_version: str,
    ) -> ChangelogAnalysis:
        """
        1. Fetch changelog from package registry or GitHub releases
        2. Extract entries between from_version and to_version
        3. Use LLM to classify changes as breaking/non-breaking
        4. Extract API signature changes
        5. Generate migration steps

        LLM system prompt:
        "You are analyzing a dependency changelog to identify breaking changes.
        For each breaking change, provide:
        - A description of what changed
        - The old API signature
        - The new API signature (if renamed/changed)
        - A migration hint for developers

        Classify the overall migration risk as:
        - safe: no API changes, version bump is sufficient
        - minor: small API changes, auto-fixable
        - major: significant changes requiring manual review"
        """
        ...
```

**Testing**:
- `Integration (mocked LLM): changelog with no breaking changes → risk_level "safe"`
- `Integration (mocked LLM): changelog with renamed function → APIChange with old/new signatures`
- `Integration (mocked LLM): major version bump with removed API → risk_level "major"`
- `Unit: changelog fetcher handles npm, PyPI, Maven registry formats`

#### 9.2 — Intelligent Code Modification

**What**: Generate code changes that handle API migrations, not just version bumps.

**Design**:

```python
@dataclass
class CodeModification:
    file_path: str
    original_content: str
    modified_content: str
    description: str           # What this change does
    confidence: float          # 0.0 - 1.0

class IntelligentFixGenerator:
    """Generates code modifications for dependency upgrades."""

    async def generate_fix(
        self,
        project_path: Path,
        dependency: Dependency,
        changelog_analysis: ChangelogAnalysis,
        call_graph: CallGraph | None,
    ) -> list[CodeModification]:
        """
        If risk_level == "safe":
            Return version bump only (manifest file modification)

        If risk_level == "minor":
            1. Find all usages of changed APIs in project source
            2. For each usage, generate the code modification using LLM
            3. Include manifest version bump
            4. Return all modifications

        If risk_level == "major":
            1. Generate modifications where confident
            2. Add TODO comments where manual review needed
            3. Set confidence < 0.5 for uncertain changes
            4. PR description warns about manual review needed

        LLM prompt for code modification:
        "You are modifying code to upgrade {package} from {old_version} to {new_version}.

        The following API change occurred:
        - Old: {old_signature}
        - New: {new_signature}
        - Migration hint: {hint}

        Here is the code that uses the old API:
        ```
        {code_context}
        ```

        Generate the modified code that uses the new API.
        Preserve the original behavior. Do not change unrelated code."
        """
        ...
```

**Testing**:
- `Integration (mocked LLM): safe upgrade → only manifest version bump`
- `Integration (mocked LLM): renamed function → code modification replaces old name with new`
- `Integration (mocked LLM): removed parameter → code modification removes parameter from call site`
- `Integration (mocked LLM): major change → TODO comments in generated code`
- `Unit: CodeModification.confidence reflects LLM certainty`
- `Unit: manifest file correctly updated for each ecosystem format`

---

## Phase 10: Natural Language Policy Authoring

### Purpose

Allow security teams to define dependency policies in plain English instead of YAML/Rego. An LLM translates natural-language rules into enforceable policy configurations. This dramatically lowers the barrier to security governance for teams without dedicated AppSec engineers.

### Tasks

#### 10.1 — Natural Language Policy Parser

**What**: Translate natural-language policy descriptions into structured policy definitions.

**Design**:

```python
# src/dsa/services/nl_policy.py
class NLPolicyService:
    """Translates natural language policy descriptions into structured policies."""

    def __init__(self, llm_client: LLMClient):
        self._llm = llm_client

    async def parse_policy(self, description: str) -> list[Policy]:
        """Parse a natural-language policy description into Policy objects.

        Example inputs:
        - "Block all GPL-licensed dependencies"
        - "No critical vulnerabilities older than 30 days"
        - "Only allow npm packages with at least 1000 weekly downloads"
        - "Block the event-stream npm package"

        LLM system prompt:
        "You are a security policy engine. Convert the following natural-language
        policy description into one or more structured policy rules.

        Available policy types:
        - license_block: {blocked_licenses: [string]}
        - license_allow: {allowed_licenses: [string]}
        - package_block: {blocked_packages: [{ecosystem, name}]}
        - severity_threshold: {max_severity: string}
        - score_threshold: {max_score: float}
        - max_cve_age_days: {days: int}
        - require_fix_within_days: {days: int, condition?: string}
        - ecosystem_restrict: {allowed_ecosystems: [string]}

        Return a JSON array of policy objects with: name, type, config, description.
        If the input is ambiguous, prefer the stricter interpretation."
        """
        ...

    async def explain_violation(
        self,
        violation: PolicyViolation,
        policy: Policy,
    ) -> str:
        """Generate a plain-language explanation of why a policy was violated
        and what the developer should do to fix it.

        Output example:
        "This dependency (event-stream@3.3.5) is blocked by organizational policy
        because it was involved in a known supply chain attack in 2018.
        Remove this package and use an alternative like mississippi or through2."
        """
        ...
```

**Testing**:
- `Integration (mocked LLM): "Block all GPL dependencies" → license_block policy with GPL variants`
- `Integration (mocked LLM): "No critical vulns older than 30 days" → max_cve_age_days + severity combo`
- `Integration (mocked LLM): ambiguous input → stricter interpretation chosen`
- `Integration (mocked LLM): explain_violation produces actionable message with alternative suggestion`
- `Unit: parsed policies validate against existing PolicyType enum`

#### 10.2 — NL Policy CLI & API

**What**: CLI and API interface for creating policies from natural language.

**Design**:

```python
# CLI
@policy.command()
@click.argument("description")
def create_from_text(description: str):
    """Create a policy from a natural-language description.

    Example: dsa policy create-from-text "Block all GPL-licensed dependencies"
    """
    # Parse NL → structured policies
    # Display parsed policies for confirmation
    # Persist on user confirmation
    ...

# API
@router.post("/api/v1/policies/from-text", response_model=list[PolicyResponse])
async def create_policy_from_text(request: NLPolicyRequest):
    """Create policies from natural language description.

    Request: {"description": "Block all GPL dependencies", "auto_confirm": false}
    Response: list of parsed policies (not yet persisted unless auto_confirm=true)
    """
    ...
```

**Testing**:
- `E2E: dsa policy create-from-text "Block GPL" → policy displayed, confirmation prompt`
- `Integration: POST /api/v1/policies/from-text → 200 with parsed policies`
- `Integration: POST with auto_confirm=true → policies persisted immediately`

---

## Phase 11: Container Image Scanning

### Purpose

Extend scanning from source-code lockfiles to container images, covering both OS-level packages (apt, apk, rpm) and language-level dependencies embedded in the image. This matches Trivy's breadth while adding the reachability and scoring advantages.

### Tasks

#### 11.1 — Container Image Layer Extraction

**What**: Extract filesystem layers from Docker/OCI images to discover installed packages.

**Design**:

```python
# src/dsa/parsers/container.py
import tarfile
from dataclasses import dataclass

@dataclass
class ContainerLayer:
    digest: str
    files: list[str]
    os_packages: list[ParsedDependency]
    language_deps: list[ParsedDependency]

class ContainerImageParser:
    """Extracts dependencies from container images."""

    async def parse_image(self, image_ref: str) -> list[ParseResult]:
        """Parse a container image reference (e.g., "nginx:latest", "myapp:v1.2").

        Steps:
        1. Pull image manifest (OCI distribution spec)
        2. Download and extract each layer
        3. Parse OS package databases:
           - /var/lib/dpkg/status (Debian/Ubuntu)
           - /lib/apk/db/installed (Alpine)
           - /var/lib/rpm/rpmdb.sqlite (RHEL/Fedora)
        4. Discover and parse language lockfiles in the filesystem
        5. Return combined OS + language ParseResults
        """
        ...

    def _parse_dpkg_status(self, content: str) -> list[ParsedDependency]:
        """Parse Debian dpkg status file for installed packages."""
        ...

    def _parse_apk_installed(self, content: str) -> list[ParsedDependency]:
        """Parse Alpine apk installed database."""
        ...
```

**Testing**:
- `Integration: parse_image for alpine:3.19 → OS packages with versions`
- `Integration: parse_image for node:20-slim → OS packages + npm deps if present`
- `Unit: dpkg status parsing extracts package name, version, architecture`
- `Unit: apk installed parsing extracts package name, version`
- `Fixture: tests/fixtures/container/dpkg-status-sample`

#### 11.2 — Container Scan CLI & API

**What**: Add `dsa scan --image <ref>` to the CLI and container scan support to the API.

**Design**:

```python
# Extended CLI
@click.command()
@click.argument("target")
@click.option("--image", is_flag=True, help="Scan a container image instead of a directory")
def scan(target: str, image: bool, ...):
    if image:
        # Parse container image
        results = await container_parser.parse_image(target)
    else:
        # Parse directory (existing behavior)
        results = service.discover_and_parse(Path(target))
    ...
```

```bash
dsa scan --image nginx:1.25 --format sarif
dsa scan --image myregistry.io/myapp:latest --fail-on high
```

**Testing**:
- `E2E: dsa scan --image alpine:3.19 → OS package vulnerabilities listed`
- `E2E: dsa scan --image with private registry → authentication via Docker config`
- `Integration: container scan findings persisted with ecosystem="os-alpine" / "os-debian"`

---

## Phase 12: Web Dashboard

### Purpose

Build a web-based dashboard for viewing organization-wide vulnerability status, managing policies, and tracking remediation progress. This phase transforms the tool from a CLI/API-only product into a full SaaS-ready platform.

### Tasks

#### 12.1 — Dashboard Backend API Extensions

**What**: Add API endpoints for dashboard views: organization overview, project list, vulnerability trends, policy management.

**Design**:

```python
# src/dsa/api/routes/dashboard.py
@router.get("/api/v1/dashboard/overview")
async def dashboard_overview() -> DashboardOverview:
    """Aggregate statistics across all projects.

    Returns:
    {
      "total_projects": 45,
      "total_scans_last_30d": 1200,
      "open_findings": {"critical": 3, "high": 15, "medium": 42, "low": 89},
      "mean_time_to_fix_days": 4.2,
      "policy_violations_last_30d": 7,
      "trend": [{"date": "2026-05-01", "critical": 5, "high": 18, ...}, ...]
    }
    """
    ...

@router.get("/api/v1/dashboard/projects")
async def dashboard_projects(
    sort_by: str = "risk_score",
    limit: int = 50,
) -> list[ProjectSummary]:
    """List projects sorted by aggregate risk score."""
    ...
```

**Testing**:
- `Integration: GET /api/v1/dashboard/overview → 200 with aggregate stats`
- `Integration: overview counts match actual finding counts in DB`
- `Integration: trend data covers last 30 days with daily granularity`

#### 12.2 — Next.js Dashboard Frontend

**What**: Build a React/Next.js dashboard with project overview, finding detail, and policy management views.

**Design**:

```
dashboard/
├── package.json
├── next.config.js
├── src/
│   ├── app/
│   │   ├── layout.tsx
│   │   ├── page.tsx                    # Dashboard overview
│   │   ├── projects/
│   │   │   ├── page.tsx               # Project list
│   │   │   └── [id]/
│   │   │       ├── page.tsx           # Project detail + recent scans
│   │   │       └── findings/
│   │   │           └── page.tsx       # Findings table with filters
│   │   ├── policies/
│   │   │   └── page.tsx               # Policy management
│   │   └── settings/
│   │       └── page.tsx               # Configuration
│   ├── components/
│   │   ├── SeverityBadge.tsx
│   │   ├── RiskScoreGauge.tsx
│   │   ├── FindingsTable.tsx
│   │   ├── VulnerabilityTrend.tsx     # Chart component
│   │   └── PolicyEditor.tsx
│   └── lib/
│       └── api.ts                     # API client (fetch wrapper)
```

Key views:
- **Overview**: Total findings by severity, trend chart, top-risk projects
- **Project detail**: Recent scans, open findings sorted by composite score, SBOM download
- **Findings table**: Sortable, filterable by severity/ecosystem/reachability
- **Policy management**: Create/edit/delete policies, NL policy input

**Testing**:
- `E2E (Playwright): dashboard loads and shows project count`
- `E2E (Playwright): clicking a project navigates to detail page with findings`
- `E2E (Playwright): severity filter reduces visible findings`
- `E2E (Playwright): policy creation via NL input form works`

---

## Phase Summary & Dependencies

```
Phase 1: Foundation & Configuration       ─── required by everything
    │
Phase 2: Manifest Parsing                 ─── requires Phase 1
    │
Phase 3: Vulnerability Data Integration   ─── requires Phase 2
    │
Phase 4: SBOM Generation                  ─── requires Phase 2
    │                                          (can parallel with Phase 3)
Phase 5: SARIF Output & CI/CD             ─── requires Phase 3
    │
Phase 6: VCS Integration & Fix PRs        ─── requires Phase 3, Phase 5
    │
Phase 7: Policy Engine                    ─── requires Phase 3
    │                                          (can parallel with Phases 5, 6)
    │
Phase 8: Reachability Analysis            ─── requires Phase 3
    │                                          (can parallel with Phases 5, 6, 7)
    │
Phase 9: AI-Powered Fix PRs              ─── requires Phase 6, Phase 8
    │
Phase 10: NL Policy Authoring            ─── requires Phase 7
    │                                          (can parallel with Phases 8, 9)
    │
Phase 11: Container Image Scanning       ─── requires Phase 3
    │                                          (can parallel with Phases 5-10)
    │
Phase 12: Web Dashboard                  ─── requires Phases 3, 7
                                               (can parallel with Phases 8-11)
```

```
Phase 1  ──────────────────────────────────── required by all
    │
Phase 2  ──────────────────────────────────── manifest parsing
    │
    ├── Phase 3  ──────────────────────────── vuln matching (core)
    │       │
    │       ├── Phase 4 ──────────┐
    │       │   (SBOM)            │  ← can run in parallel
    │       │                     │
    │       ├── Phase 5 ──────────┤
    │       │   (SARIF/CI)        │
    │       │                     │
    │       ├── Phase 7 ──────────┤
    │       │   (Policy)          │
    │       │                     │
    │       ├── Phase 8 ──────────┤
    │       │   (Reachability)    │
    │       │                     │
    │       ├── Phase 11 ─────────┤
    │       │   (Containers)      │
    │       │                     │
    │       └── Phase 12 ─────────┘
    │           (Dashboard)
    │
    ├── Phase 6 ─── requires Phase 3 + 5
    │   (VCS/Fix PRs)
    │
    ├── Phase 9 ─── requires Phase 6 + 8
    │   (AI Fix PRs)
    │
    └── Phase 10 ── requires Phase 7
        (NL Policy)
```

---

## Definition of Done (per phase)

1. All tasks implemented with code matching the design specifications.
2. All unit tests pass (`pytest tests/unit/ -v`).
3. All integration tests pass (`pytest tests/integration/ -v`).
4. Ruff linting passes with zero warnings (`ruff check src/ tests/`).
5. Ruff formatting passes (`ruff format --check src/ tests/`).
6. mypy strict mode passes (`mypy --strict src/`).
7. Test coverage >= 85% for new code (`pytest --cov=dsa --cov-fail-under=85`).
8. Docker build succeeds (`docker build -t dsa .`).
9. Docker Compose stack starts and health check passes.
10. Alembic migrations run cleanly on both PostgreSQL and SQLite.
11. New CLI commands include `--help` documentation.
12. New API endpoints appear in auto-generated OpenAPI spec at `/docs`.
13. No hardcoded secrets or credentials in committed code.
14. All new configuration options documented with environment variable names and defaults.
