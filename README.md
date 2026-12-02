```
██╗  ██╗ █████╗ ██╗   ██╗███╗   ██╗████████╗███████╗██████╗
██║  ██║██╔══██╗██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
███████║███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
██╔══██║██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
██║  ██║██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
         Distributed Threat Hunting Engine - effront
```

<div align="center">

[![Elixir](https://img.shields.io/badge/elixir-1.18-4B275F?logo=elixir)](https://elixir-lang.org/)
[![OTP](https://img.shields.io/badge/OTP-27-A90533?logo=erlang)](https://www.erlang.org/)
[![PostgreSQL](https://img.shields.io/badge/postgresql-16+-336791?logo=postgresql)](https://www.postgresql.org/)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

</div>

---

```
+===========================================================================+
|  HAUNTER -- Elixir/OTP Threat Hunting Engine                              |
+===========================================================================+
|  Defensive security platform that ingests, normalizes, enriches and       |
|  correlates security telemetry to produce actionable detections.          |
|  Broadway pipeline, declarative YAML rules, OTP supervision,              |
|  PostgreSQL-first persistence, identity-bound multi-tenancy.              |
|  Consumes OhmZ (network discovery) and AnarCry (security assessment)      |
|  outputs. ARTEX MCP gateway integration via 13 read-only tools.           |
+===========================================================================+
```

```
+--------------------------------------------------------------------------+
|  Pipeline: Broadway + GenStage, durable inbox, at-least-once delivery    |
|  Rules: YAML compiler, 14 operators, boolean combinators, Sigma subset   |
|  Correlation: time-window grouping, threshold + sequence detection       |
|  Storage: PostgreSQL, idempotent events, lease-based inbox, audit trail  |
|  API: 25 HTTP endpoints, Bearer auth, tenant isolation, rate limiting    |
|  Integrations: OhmZ (JSON/NDJSON), AnarCry (native + SARIF v2.1.0)       |
|  Purple Team: 4-way coverage classification, per-category reporting      |
|  Security: evidence redaction, RBAC, bounded inputs, no eval             |
+--------------------------------------------------------------------------+
```

> *Nothing hides forever.*

---

## Ecosystem

```
EFFRONT SECURITY ECOSYSTEM

+-- OhmZ       [Zig]     Network discovery and fingerprinting
+-- AnarCry    [Java]    Offensive and application security testing
+-- Haunter    [Elixir]  Defensive detection and security intelligence
+-- ARTEX      [Go]      Security Intelligence MCP Gateway
```

**OhmZ discovers. AnarCry assesses. Haunter hunts.**

| Component | Stack | Responsibility |
|-----------|-------|----------------|
| [OhmZ](https://github.com/effront/OhmZ) | Zig 0.14.1 | Network discovery, 8 scan types, 45 signatures, OS fingerprinting |
| [AnarCry](https://github.com/effront/anarcry) | Java 27 | Security assessment, 44 modules, 47 KB entries, SARIF export |
| **Haunter** | Elixir / OTP 27 | Threat hunting, detection rules, event correlation, incident management |
| ARTEX | Go 1.26 | MCP gateway, AI tool orchestration, multi-backend dispatch |

---

## Architecture

<details>
<summary><kbd>Modules (click to expand)</kbd></summary>

```
+---------------------------------------------------------------------------+
|  SPECTER -- Event Ingestion                                               |
|  [x] Broadway pipeline      -- bounded processing with backpressure       |
|  [x] JSON/NDJSON adapter    -- streaming file reader with checkpoints     |
|  [x] Durable inbox          -- lease-based at-least-once delivery         |
|  [x] Source workers          -- per-source GenServer with health metrics  |
|  [x] Event normalization    -- redaction, timestamps, idempotency keys    |
|  [x] Schema validation      -- versioned envelope, type checking          |
|                                                                           |
|  PHANTOM -- Detection Engine                                              |
|  [x] YAML rule compiler     -- 14 operators, boolean combinators          |
|  [x] Single-event evaluator -- dot-notation field resolution              |
|  [x] Bounded regex          -- length limit + timeout via Task.async      |
|  [x] Rule store (ETS)       -- atomic reload, version tracking            |
|  [x] Sigma translator       -- selection/filter/condition subset          |
|  [x] Content hashing        -- SHA-256 per rule version                   |
|                                                                           |
|  SHADOW -- Behavioral Analysis                                            |
|  [x] Per-entity baselines   -- ETS with TTL and cardinality limits        |
|  [x] Brute force detection  -- N failures in configurable window          |
|  [x] Frequency anomaly      -- rate exceeds baseline * multiplier         |
|  [x] New entity detection   -- first seen for entity key                  |
|                                                                           |
|  WRAITH -- Threat Intelligence                                            |
|  [x] IOC matching           -- IP, domain, hash indicators                |
|  [x] Exact match only       -- no substring false positives               |
|  [x] Expiry + provenance    -- expired indicators skip active matching    |
|                                                                           |
|  NIGHTMARE -- Correlation Engine                                          |
|  [x] Time windows           -- sliding/tumbling with watermarks           |
|  [x] Threshold rules        -- count_gte/count_lte per group              |
|  [x] Bounded state          -- max keys, TTL, eviction telemetry          |
|  [x] Incident grouper       -- alert clustering with configurable keys    |
|                                                                           |
|  ECLIPSE -- Incidents & Alerts                                            |
|  [x] Alert state machine    -- new/acknowledged/investigating/resolved    |
|  [x] Incident management    -- new/investigating/contained/resolved/closed|
|  [x] Notification dispatch  -- webhook delivery with bounded retry        |
|  [x] Scoped suppressions    -- author, reason, expiry, audit trail        |
|                                                                           |
|  ORACLE -- Asset & Risk Context                                           |
|  [x] Asset inventory        -- identifiers, criticality, first/last seen  |
|  [x] Service observations   -- OhmZ ScanRecord mapped to observations     |
|  [x] Finding management     -- AnarCry findings with dedup + redaction    |
|  [x] Risk scoring           -- 100*(0.45*S + 0.25*C + 0.20*A + 0.10*E)    |
|  [x] Coverage tracking      -- Purple Team assessment runs                |
|                                                                           |
|  GRAVEYARD -- Storage & Retention                                         |
|  [x] Idempotent events      -- ON CONFLICT DO NOTHING by event_id         |
|  [x] Durable inbox          -- FOR UPDATE SKIP LOCKED lease claims        |
|  [x] Audit entries          -- immutable append-only history              |
|  [x] Rule versions          -- hash, activation time, definition          |
|                                                                           |
|  REVENANT -- Replay & Investigation                                       |
|  [x] Isolated replay        -- pinned rules, separate namespace           |
|  [x] A/B comparison         -- new, removed, unchanged match diffs        |
|  [x] Run lineage            -- input manifest, ruleset hashes             |
+---------------------------------------------------------------------------+
```

</details>

<details>
<summary><kbd>OTP Supervision Tree (click to expand)</kbd></summary>

```
Haunter.Application (one_for_one)
+-- Haunter.Repo
+-- Haunter.Registry
+-- Haunter.Phantom.RuleStore (ETS-backed GenServer)
+-- Haunter.SourceSupervisor (DynamicSupervisor)
|   +-- SourceWorker per configured source
+-- Haunter.PipelineSupervisor (DynamicSupervisor)
|   +-- Broadway pipeline / bounded producers
+-- Haunter.CorrelationSupervisor (DynamicSupervisor)
|   +-- Partition workers and bounded state
+-- HaunterApi.Endpoint (Plug/Cowboy)
```

</details>

<details>
<summary><kbd>Event Flow (click to expand)</kbd></summary>

```
Authorized telemetry
  |
  v
Specter adapters (JSON, NDJSON, syslog, HTTP)
  |
  v
Validation + normalization + redaction
  |
  v
Durable event inbox (PostgreSQL)
  |
  v
Broadway pipeline
  |-- Phantom rules (single-event predicates)
  |-- Shadow behavioral (baselines, thresholds)
  |-- Wraith enrichment (IOC matching)
  |
  v
Nightmare correlation (time windows, sequences)
  |
  v
Eclipse alerts + incidents
  |
  v
Watchtower API / notifications
```

</details>

---

## Integrations

### OhmZ (Network Discovery)

Import OhmZ JSON (`-oJ`) and NDJSON scan results into asset observations.

```bash
# Import OhmZ scan results
haunter import ohmz ./scan_results.json

# NDJSON format also supported
haunter import ohmz ./scan_results.ndjson
```

Mapped fields from `ScanRecord`:

| OhmZ Field | Haunter Field | Notes |
|------------|---------------|-------|
| `ip` (u32/string) | `ip` (string) | Auto-converts u32 to dotted-quad |
| `port` (u16) | `port` (integer) | Preserved |
| `protocol` | `protocol` | tcp/udp |
| `status` | `status` | open/closed/filtered - all three preserved |
| `service` | `service` | Nullable, requires `-sV` |
| `version` | `version` | Nullable, requires `-sV` |
| `tls` | `tls` | Boolean TLS detection |
| `scripts` | Parsed metadata | Pipe-delimited script results |
| `rtt_us` | `rtt_us` | Microsecond latency |
| `timestamp` (Unix i64) | `observed_at` (UTC) | Auto-converted |

### AnarCry (Security Assessment)

Import AnarCry findings in native JSON or SARIF v2.1.0 format.

```bash
# Native JSON
haunter import anarcry ./anarcry-findings-2026-12-01.json

# SARIF v2.1.0
haunter import anarcry ./anarcry-report.sarif.json --format sarif
```

Mapped fields from 12-field `Finding` record:

| AnarCry Field | Haunter Field | Notes |
|---------------|---------------|-------|
| `module` | `module` | Scanner module (SQLi, XSS, SSRF, etc.) |
| `endpoint` | `endpoint` | Affected URL/path |
| `title` | `title` | Finding title |
| `severity` | `severity` | CRITICAL/HIGH/MEDIUM/LOW/INFO |
| `evidence` | `evidence` | **Redacted** before persistence |
| `reproduction` | `reproduction` | **Redacted** (tokens, auth headers stripped) |
| `cweId` / `cweTitle` | `cwe_id` / `cwe_title` | CWE classification |
| `cvssVector` / `cvssScore` | `cvss_vector` / `cvss_score` | CVSS v3.1 |

Deduplication by `module|endpoint|title`. Evidence redaction covers: JWT tokens, Bearer tokens, AWS access keys, API keys, passwords, cookies, GitHub PATs, PEM private keys.

### Purple Team Coverage

Correlate offensive findings with defensive detections.

```
01 Discover (OhmZ)  -->  02 Assess (AnarCry)  -->  03 Detect (Haunter)
         ^                                                   |
         |                                                   v
05 Improve (Analyst)  <--  04 Analyze (ARTEX AI)
```

Each test case classified as:
- **Detected** - matching events AND matching alert fired
- **Observed but not detected** - events present, no alert
- **Unobserved** - no matching events in window
- **Unknown** - insufficient telemetry or ambiguous mapping

### ARTEX MCP Gateway

Haunter exposes 13 read-only tools through the ARTEX middleware:

| MCP Tool | Description | Required Params |
|----------|-------------|-----------------|
| `haunter_query_events` | Query normalized security events | `time_range` |
| `haunter_list_alerts` | Active security alerts | - |
| `haunter_get_incident` | Incident details | `incident_id` |
| `haunter_correlate_events` | Historical event correlations | `time_range` |
| `haunter_lookup_ioc` | Search indicators of compromise | `indicator` |
| `haunter_asset_risk` | Asset risk assessment | `asset_id` |
| `haunter_get_timeline` | Incident event timeline | `incident_id` |
| `haunter_list_detections` | Triggered detection rules | - |
| `haunter_detection_coverage` | MITRE ATT&CK coverage | - |
| `haunter_honeypot_activity` | Deception telemetry | - |
| `haunter_search_findings` | Imported scanner findings | `query` |
| `haunter_purple_team_report` | Defensive coverage report | `assessment_id` |
| `haunter_engine_health` | Engine and pipeline health | - |

All tools return the versioned `BackendResult` envelope with typed `Data`, `ResultType` discriminator, and `Metadata` (duration, cache status, observed time, pagination cursor). Tenant identity derived from authenticated session, never from tool arguments.

---

## HTTP API

### Core Endpoints

| Method | Route | Description |
|--------|-------|-------------|
| `POST` | `/api/v1/events` | Bounded authenticated batch ingestion |
| `GET` | `/api/v1/events` | Paginated event queries (source, time, type, asset) |
| `GET` | `/api/v1/alerts` | Filter alerts (severity, status, time range) |
| `GET` | `/api/v1/alerts/:id` | Alert detail with matched predicates |
| `GET` | `/api/v1/incidents` | Incident listing |
| `PATCH` | `/api/v1/incidents/:id` | State/assignment transition (audited) |
| `POST` | `/api/v1/rules/validate` | Validate candidate rule definition |
| `POST` | `/api/v1/replays` | Create isolated replay run |
| `GET` | `/api/v1/replays/:id` | Replay status and results |
| `POST` | `/api/v1/imports` | Register bounded offline import |
| `GET` | `/health/live` | Minimal liveness |
| `GET` | `/health/ready` | Dependency readiness |

### Authentication

Bearer token in `Authorization` header. Session binds tenant scope, roles, and permissions. Cross-tenant access rejected. Per-operation authorization checked before dispatch.

```bash
curl -H "Authorization: Bearer $API_KEY" \
     http://localhost:4000/api/v1/alerts?severity=high
```

---

## Detection Rules

Declarative YAML rules with no arbitrary code execution.

```yaml
schema_version: 1
id: haunter.auth.brute-force
version: 1
name: Brute force authentication attempt
status: active
severity: high
match:
  all:
    - field: event_type
      op: eq
      value: authentication.failure
    - field: network.source_ip
      op: exists
aggregate:
  group_by: [asset_id, network.source_ip]
  window_seconds: 300
  count_gte: 10
metadata:
  attack_techniques: [T1110]
  description: Multiple authentication failures from the same source.
```

### Supported Operators

| Operator | Description |
|----------|-------------|
| `eq`, `neq` | Equality / inequality |
| `in`, `not_in` | Membership in list |
| `exists`, `not_exists` | Field presence |
| `contains`, `starts_with`, `ends_with` | String matching |
| `regex` | Bounded pattern (length + timeout limited) |
| `gt`, `gte`, `lt`, `lte` | Numeric comparison |

Boolean combinators: `all` (AND), `any` (OR), `not` (inversion). Dot-notation field resolution (`network.source_ip`, `actor.id`). Sigma rule subset translation supported.

---

## Quickstart

### Requirements

- Elixir 1.18+ / OTP 27+
- PostgreSQL 16+

### Setup

```bash
git clone https://github.com/effront/Haunter.git
cd Haunter

# Install dependencies
mix deps.get

# Create and migrate database
mix ecto.setup

# Run tests
mix test

# Start the engine
mix run --no-halt
```

### Docker Compose

```bash
docker compose up -d
```

### Configuration

Environment variables for production:

| Variable | Description | Default |
|----------|-------------|---------|
| `DATABASE_URL` | PostgreSQL connection string | Required |
| `SECRET_KEY_BASE` | Session encryption key | Required |
| `PORT` | HTTP API port | `4000` |
| `POOL_SIZE` | Database connection pool | `20` |
| `ARTEX_BASE_URL` | ARTEX middleware URL | Optional |
| `ARTEX_API_KEY` | ARTEX service credential | Optional |

---

## Data Model

### Normalized Event (v1)

```json
{
  "schema_version": 1,
  "event_id": "evt-01-example",
  "source_id": "lab-linux-01",
  "occurred_at": "2026-12-02T12:00:00Z",
  "ingested_at": "2026-12-02T12:00:01Z",
  "event_type": "authentication.failure",
  "category": "authentication",
  "asset_id": "asset-lab-01",
  "actor": {"id": "user-01"},
  "network": {"source_ip": "192.0.2.10"},
  "outcome": "failure",
  "attributes": {"service": "sshd"},
  "tags": ["lab"]
}
```

### Schemas

14 Ecto schemas: Event, Asset, AssetObservation, Finding, RuleVersion, Alert, Incident, Suppression, Notification, Indicator, ReplayRun, CoverageRun, AuditEntry, InboxItem.

---

## Testing

```bash
# Unit tests (default)
mix test

# All tests including integration and property
mix test.all

# Integration tests only (requires PostgreSQL)
mix test.integration

# Property-based tests (StreamData)
mix test.property

# Format and static analysis
mix format --check-formatted
mix credo
```

| Level | Count | Coverage |
|-------|-------|----------|
| Unit | 329 | Normalizers, validators, predicates, scoring, state machines, adapters, redaction |
| Property | 14 | Random inputs, dedup determinism, window boundaries |
| Integration | Tagged | Pipeline E2E, imports, API, failure scenarios, A/B comparison |
| Security | Tagged | OWASP patterns, tenant isolation, SQL injection, XSS, path traversal |

---

## Project Structure

```
haunter/
+-- lib/haunter/
|   +-- specter/          # Event ingestion and normalization
|   +-- phantom/          # Detection rule compiler and evaluator
|   +-- shadow/           # Behavioral analysis and baselines
|   +-- wraith/           # Threat intelligence enrichment
|   +-- nightmare/        # Correlation engine and windows
|   +-- eclipse/          # Alerts, incidents, notifications
|   +-- oracle/           # Asset inventory, risk, coverage
|   +-- graveyard/        # Storage, retention, inbox, audit
|   +-- revenant/         # Replay and investigation
|   +-- integrations/     # OhmZ, AnarCry, SARIF, Purple Team
|   +-- config/           # Settings and validation
+-- lib/haunter_api/
|   +-- controllers/      # 8 controller modules
|   +-- plugs/            # Auth, tenant, rate limiter, pagination
+-- priv/repo/migrations/ # 12 PostgreSQL migrations
+-- rules/                # Detection rules (builtin + examples)
+-- schemas/              # JSON Schema contracts
+-- test/
|   +-- unit/             # Unit tests
|   +-- integration/      # Integration + failure + A/B tests
|   +-- property/         # StreamData property tests
|   +-- security/         # Security-focused tests
|   +-- fixtures/         # OhmZ, AnarCry, SARIF, event fixtures
+-- config/               # Environment configs
+-- devdocs/              # PRD and integration specs
```

---

## Roadmap

| Release | Milestone | Status |
|---------|-----------|--------|
| v0.1.0 | Genesis - core pipeline, rules, replay | **Current** |
| v0.2.0 | Specter - Linux sources, authenticated ingestion | Planned |
| v0.3.0 | Phantom - rule lifecycle, Sigma subset, ATT&CK | Planned |
| v0.4.0 | Nightmare - windowed correlation, incidents, IOCs | Planned |
| v0.5.0 | Poltergeist - isolated decoys, canaries | Planned |
| v0.6.0 | Watchtower - Phoenix LiveView, RBAC | Planned |
| v0.7.0 | Convergence - scanner adapters, coverage reports | Planned |
| v1.0.0 | Haunting - distributed workers, hardening | Planned |

---

## Security

This tool is designed for authorized defensive security operations only. All security assessments must be authorized and scoped. Human operators retain control of any active response or assessment action.

**Reporting vulnerabilities:** Email security@effront.gg. 48h initial response. Do not open public GitHub issues for security vulnerabilities.

See [SECURITY.md](SECURITY.md) for the full policy.

---

## License

[AGPL-3.0](LICENSE)

---

**HAUNTER - Nothing hides forever.**
*Built for defenders.

Powered by effront.*
