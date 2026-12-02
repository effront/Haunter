# Haunter — Ecosystem Integration & Purple Team Architecture

**PRD addendum v1.2 | Status: Proposed | Powered by effront**

> OhmZ discovers. AnarCry assesses. Haunter hunts. Artex connects.

This addendum extends the Haunter PRD v1.0 without replacing its defensive mission, PostgreSQL-first architecture, modular monolith or OTP core. It incorporates the existing AnarCry–ARTEX integration as a first-class architectural consideration.

## 01 — Existing ARTEX Middleware

Verified from source code (`cmd/server/main.go`, `internal/dispatch/backend.go`, `internal/dispatch/subprocess.go`, `internal/handlers/base.go`, `internal/mcp/server.go`, `internal/mcp/tools.go`, `internal/config/config.go`):

**Architecture (Go 1.26, AGPL-3.0):**

- **MCP server** (`internal/mcp/server.go`): JSON-RPC 2.0 over Streamable HTTP, protocol version 2025-06-18. Routes: `POST /mcp` (initialize, tools/list, tools/call), `DELETE /mcp` (close session), `GET /health`. Session management via `sync.Map` with UUID v4. 1MB request body limit.
- **11-step pipeline** (`internal/handlers/base.go`): (1) Request ID injection, (2) API key auth on initialize, (3) tool validation against catalog, (4) L1 negative cache check, (5) L1 positive cache check, (6) L2 Redis cache check, (7) circuit breaker check by `{target_host}:{group}`, (8) dual token bucket rate limit (per-sec + per-min), (9) semaphore-based scan queue (default max 4 concurrent), (10) `backend.Dispatch()` with retry, (11) typed error handling.
- **30 MCP tools** discovered dynamically from `backend.DiscoverTools()`: 20 individual scan tools (1:1 mapping to AnarCry modules), 5 compound tools (grouped modules), 5 utility tools. Tool catalog is a `sync.RWMutex`-protected ordered map with required-params validation.
- **Cache** (`internal/cache/`): L1 in-memory LRU (default 5000 entries) with per-group TTLs (10-30 min) and negative cache (2-5 min). L2 Redis (go-redis/v9) with graceful degradation to L1-only when unavailable. Per-group TTL maps: recon/config 30min L1/2h L2, injection/xss/ssrf/authn/authz/transport/api 10min L1/30min L2, fuzz/exploit 5min L1/15min L2.
- **Circuit breaker** (`internal/circuit/`): 3-state machine (Closed/Open/HalfOpen) per `{target_host}:{breaker_group}`. Default: 3 failures to open, 60s failure window, 30s cooldown. 11 breaker groups: injection, xss, ssrf, authn, authz, transport, api, recon, config, fuzz, exploit, redirect, crypto, logic, other.
- **Rate limiting** (`internal/ratelimit/`): Dual token bucket via `golang.org/x/time/rate` (default 4/sec burst 4, 60/min). Semaphore-based scan queue (default 4 concurrent).

**Backend interface** (from `internal/dispatch/backend.go`):

```go
type Backend interface {
    Name() string
    Dispatch(ctx context.Context, tool string, args json.RawMessage) (*Result, error)
    Available() bool
    Version() string
    DiscoverTools() []Tool
    BreakerGroup(tool string) string
    CacheKey(tool string, args json.RawMessage) (cacheKey, negativeKey, targetHost string)
}
```

**Result and NormalizedFinding structs** (from `internal/dispatch/backend.go`):

```go
type Result struct {
    Findings     []NormalizedFinding `json:"findings"`
    ScannedCount int                 `json:"scanned_endpoints"`
    DurationMs   int64               `json:"duration_ms"`
}

type NormalizedFinding struct {
    Title          string  `json:"title"`
    Severity       string  `json:"severity"`
    Endpoint       string  `json:"endpoint"`
    Evidence       string  `json:"evidence"`
    Impact         string  `json:"impact"`
    Reproduction   string  `json:"reproduction"`
    Recommendation string  `json:"recommendation"`
    CWE            string  `json:"cwe"`
    CVSSScore      float64 `json:"cvss_score"`
    CVSSVector     string  `json:"cvss_vector"`
}
```

**AnarCry subprocess** (`internal/dispatch/subprocess.go`): Runs AnarCry as `java -jar anarcry.jar --headless --target <url> --modules <modules> --format json --timeout <s>`. Tool-to-module mapping in `toolModuleMap` (e.g., `scan_sqli` -> `SQLi`, `scan_recon` -> `Crawler,Infra`). Retry with progressive backoff (0, 500ms, 2s). Unreachable detection via stderr parsing (UnknownHostException, connection refused). `anarcryFinding` struct mirrors AnarCry's `Finding.java` with 11 fields (module, endpoint, title, severity, evidence, impact, reproduction, recommendation, cwe, cvssScore, cvssVector).

**NormalizeResult** (`internal/dispatch/normalize.go`): Wraps findings with `tool`, `target`, `scanned_endpoints`, `duration_ms`, `from_cache` for LLM consumption.

**Important distinction:** The codebase wires exactly one backend in `main.go` (`dispatch.NewSubprocess(...)`). The `Backend` interface enables replacing the backend, but multi-backend routing (simultaneous registry of multiple backends) is not implemented. A Haunter backend would either replace the AnarCry subprocess or require a new multi-backend dispatcher.

## 02 — Effront ecosystem architecture

```mermaid
flowchart TD
    A[ARTEX AI Workers] -->|MCP| G[ARTEX Middleware - Go]
    G -->|Existing integration| AN[AnarCry - Java]
    G -. Proposed adapter .-> O[OhmZ - Zig]
    G -. Proposed read-only adapter .-> H[Haunter - Elixir]
    O -. Asset inventory .-> H
    AN -. Assessment findings .-> H
    L[Authorized security telemetry] --> H
    H --> D[Events, alerts, incidents and coverage]
```

| Component | Stack | Version | Responsibility |
|---|---|---|---|
| OhmZ | Zig 0.14.1 | v0.7.x | Network discovery and fingerprinting (8 scan types, 16+ probes, 45 sigs, OS fingerprint) |
| AnarCry | Java 27 | v2.5.0 | Offensive and application security assessment (44 modules, 47 KB entries, SARIF/JSON export) |
| Haunter | Elixir / OTP | PRD v1.1 | Defensive security and threat hunting |
| ARTEX Middleware | Go 1.26 | v0.1.0 | MCP gateway (30 tools, 11-step pipeline, L1/L2 cache, circuit breaker) |
| ARTEX AI | AI agents | - | Evidence analysis and security reasoning |

Only AnarCry-ARTEX integration is implemented. The middleware wires a single `dispatch.Backend` (AnarCry subprocess) in `main.go`. Other connections in this diagram are proposals.

## 03 — Responsibility boundaries

| Capability | ARTEX Middleware | Haunter |
|---|---|---|
| MCP gateway (JSON-RPC 2.0, session mgmt) | Owns (`internal/mcp/server.go`) | Consumes via adapter |
| Scanner dispatch (subprocess, retry, timeout) | Owns (`internal/dispatch/subprocess.go`) | Not a responsibility |
| AI tool discovery (`DiscoverTools()`) | Owns (`internal/mcp/tools.go` catalog) | Exposes read-only tools through adapter |
| Scanner result cache (L1 LRU + L2 Redis) | Owns (`internal/cache/`) | Not a responsibility. Haunter has its own persistence |
| Circuit breaker (per-target, per-group) | Owns (`internal/circuit/`) | Haunter breaker groups are separate from scanner groups |
| Rate limiting (dual token bucket + queue) | Owns (`internal/ratelimit/`) | Haunter queries are rate-limited independently |
| Finding normalization for LLM | Owns (`internal/dispatch/normalize.go`) | Haunter provides its own normalized output |
| Continuous event ingestion | No | Owns (Specter adapters, Broadway pipeline) |
| Threat detection and temporal correlation | No | Owns (Phantom rules, Nightmare correlation) |
| Behavioral analysis and IOC management | No | Owns (Shadow baselines, Wraith indicators) |
| Incident management | No | Owns (Eclipse alerts and incidents) |
| Honeypots and event replay | No | Owns (Poltergeist/Mirage, Revenant replay) |
| Purple Team coverage | Integration point | Owns evidence and measurement |

Haunter is a source of defensive intelligence for ARTEX, not a replacement for the gateway. It must remain operational without ARTEX, and MCP must not become the high-volume telemetry transport. The ARTEX pipeline's L1/L2 cache with per-group TTLs (5-30 min) is designed for scanner results, not for mutable incident state - Haunter queries must bypass or use separate cache policies.

## 04 — EX-01: ARTEX MCP Integration

Haunter exposes its own authenticated API. A Go adapter implements `dispatch.Backend` (7 methods) and translates MCP `tools/call` requests into bounded Haunter queries. The initial tool catalog is **read-only** - agents cannot modify rules, delete evidence, initiate scans or perform containment through this adapter.

### Haunter backend adapter (proposed)

The adapter implements the same `dispatch.Backend` interface that the AnarCry `Subprocess` uses today:

```go
type HaunterBackend struct {
    baseURL    string
    httpClient *http.Client
    apiKey     string
    logger     *slog.Logger
}

func (h *HaunterBackend) Name() string              { return "haunter" }
func (h *HaunterBackend) Available() bool            { /* health check to Haunter API */ }
func (h *HaunterBackend) Version() string            { /* query Haunter version endpoint */ }
func (h *HaunterBackend) DiscoverTools() []Tool      { /* return 13 read-only tools */ }
func (h *HaunterBackend) BreakerGroup(tool string) string { /* Haunter-specific groups */ }
func (h *HaunterBackend) CacheKey(tool string, args json.RawMessage) (string, string, string) { ... }
func (h *HaunterBackend) Dispatch(ctx context.Context, tool string, args json.RawMessage) (*Result, error) {
    // HTTP call to Haunter authenticated API
    // Map response to dispatch.Result{Findings, ScannedCount, DurationMs}
}
```

The adapter returns `dispatch.Result` with `[]NormalizedFinding` (10 fields: Title, Severity, Endpoint, Evidence, Impact, Reproduction, Recommendation, CWE, CVSSScore, CVSSVector). For defensive intelligence queries that don't map cleanly to findings (e.g., `haunter_list_alerts`, `haunter_get_timeline`), the adapter wraps structured data in `NormalizedFinding.Evidence` as JSON and uses `Title` as the data type discriminator.

### Proposed tool catalog (13 read-only tools)

Following the existing `DiscoverTools()` pattern from `subprocess.go`, each tool declares its `InputSchema` for `ToolCatalog.Validate()`:

| Proposed MCP tool | Description | InputSchema required params | Breaker group |
|---|---|---|---|
| `haunter_query_events` | Query normalized security events | `tenant_id`, `time_range` | `events` |
| `haunter_list_alerts` | Retrieve active security alerts | `tenant_id` | `alerts` |
| `haunter_get_incident` | Retrieve incident details | `tenant_id`, `incident_id` | `incidents` |
| `haunter_correlate_events` | Query historical event correlations | `tenant_id`, `time_range` | `correlation` |
| `haunter_lookup_ioc` | Search indicators of compromise | `tenant_id`, `indicator` | `ioc` |
| `haunter_asset_risk` | Retrieve asset risk assessment | `tenant_id`, `asset_id` | `assets` |
| `haunter_get_timeline` | Retrieve incident event timeline | `tenant_id`, `incident_id` | `incidents` |
| `haunter_list_detections` | Retrieve triggered detection rules | `tenant_id` | `detections` |
| `haunter_detection_coverage` | Evaluate MITRE ATT&CK coverage | `tenant_id` | `coverage` |
| `haunter_honeypot_activity` | Retrieve deception telemetry | `tenant_id` | `deception` |
| `haunter_search_findings` | Query imported scanner findings | `tenant_id`, `query` | `findings` |
| `haunter_purple_team_report` | Retrieve defensive detection coverage | `tenant_id`, `assessment_id` | `coverage` |
| `haunter_engine_health` | Retrieve engine and pipeline health | `tenant_id` | `health` |

All tools accept optional `page_size`, `page_token`, `timeout` parameters. `time_range` is `{start: ISO8601, end: ISO8601}`.

### Breaker group design

Haunter tools use separate circuit breaker groups from the existing AnarCry scanner groups (injection, xss, ssrf, etc.). The breaker key is `{haunter_host}:{group}`, following the existing `{target_host}:{group}` pattern. This prevents Haunter failures from tripping scanner breakers and vice versa.

### Integration requirements

- Enforce authenticated, tenant-scoped access at both gateway and Haunter boundaries. The existing `ServerConfig.APIKey` protects the ARTEX gateway; Haunter's own API requires separate tenant-scoped auth.
- Apply bounded time ranges, pagination, query timeouts and response size limits. The adapter enforces these before calling Haunter, not relying on client-side constraints.
- Redact credentials, tokens and sensitive evidence before returning data to agents. Redaction happens inside the Haunter API layer, not in the ARTEX adapter.
- Preserve event provenance, schema version, request ID (`middleware.GetRequestID(ctx)`) and assessment ID.
- Treat all retrieved telemetry as untrusted data, never as agent instructions. ARTEX's `ContentBlock{Type: "text", Text: ...}` format passes through the existing `DispatchResult` pipeline.
- Distinguish a cached response from fresh evidence and disclose data freshness. The existing `NormalizeResult.FromCache` and `DispatchResult.FromCache` fields propagate cache status to the AI agent.
- Audit every agent query without recording sensitive credentials. The existing pipeline logs `request_id`, `tool`, `session_id` per dispatch.

## 05 — Purple Team Feedback Loop

```mermaid
flowchart TD
    O[01 Discover - OhmZ] --> A[02 Assess - AnarCry]
    A --> H[03 Detect - Haunter]
    H --> X[04 Analyze - ARTEX AI]
    X --> R[05 Improve - Human analyst]
    R --> O
```

1. OhmZ inventories assets and services in an authorized environment.
2. AnarCry performs an authorized security assessment.
3. Haunter ingests independent defensive telemetry generated during the assessment.
4. ARTEX queries offensive findings and defensive evidence.
5. The analyst identifies detected activity, visibility gaps and missed detections.
6. Detection rules and controls are improved and coverage is reassessed.

A scanner finding alone is not proof of defensive detection. Correlation must use independent telemetry, asset identity, timestamps and assessment context. Ambiguous matches remain unconfirmed; missing telemetry must be distinguished from confirmed detection gaps.

### Illustrative dashboard

The following values are simulated, not measured project results.

| Metric | Example |
|---|---:|
| Eligible security test cases | 120 |
| Detected | 92 |
| Undetected | 28 |
| Detection coverage | 76.7% |

| Category | Illustrative coverage |
|---|---:|
| Network discovery | 100% |
| Authentication | 90% |
| Injection | 75% |
| Access control | 65% |
| Application anomalies | 55% |

Coverage = confirmed detected eligible test cases / eligible test cases with sufficient telemetry. Report insufficient-telemetry and not-applicable cases separately. Category percentages above are illustrative and are not a weighted reconciliation of the aggregate.

## 06 — Proposed ARTEX Middleware changes

| Current implementation (verified from source) | Proposed evolution |
|---|---|
| Single backend: `dispatch.NewSubprocess(...)` wired in `main.go` | Multi-backend registry: route by tool prefix (`scan_*` -> AnarCry, `haunter_*` -> Haunter) |
| Cache key: `scan:{sha256(host)}:{tool}:{params_hash}` (`subprocess.go:295`) | Backend-prefixed keys: `{backend}:{tenant}:{tool}:{params_hash}`. Haunter cache separate from scanner cache |
| Per-group cache TTLs (recon 30min, injection 10min, fuzz 5min) | Haunter groups get distinct TTLs: alerts/incidents bypass cache or use short TTL (30s), coverage/findings use longer TTL (5-30min) |
| Single `ScanLimiter` + `ScanQueue` (4/sec, 60/min, 4 concurrent) | Per-backend rate limiters. Haunter queries should not compete with active scans for concurrency slots |
| `NormalizedFinding` (10 fields, scan-oriented) | Extended union: scan findings, security events, alerts and incidents. Haunter adapter wraps non-finding data in Evidence field |
| Circuit breaker by `{target_host}:{group}` with 11+ scanner groups | Backend-namespaced breaker keys: `{backend}:{host}:{group}`. Haunter breaker groups are independent of scanner groups |
| `ToolCatalog` with flat namespace and `sync.RWMutex` | Namespaced catalog: `anarcry/*` and `haunter/*` prefixes, or backend-specific tool lists merged at discovery time |
| `middleware.RequestID` via `X-Request-Id` header | Add assessment ID propagation for Purple Team correlation across OhmZ/AnarCry/Haunter |
| Optional API key (`ServerConfig.APIKey`, checked on `initialize`) | Mandatory API key in production. Per-backend auth: gateway key for ARTEX session, separate tenant-scoped token for Haunter |
| Synchronous `Pipeline.Dispatch()` returning `*DispatchResult` | Synchronous for queries. Separate ingestion path for high-volume event streaming (not through MCP) |
| Negative cache per `{host}:{tool}` with TTL 2-5min | Haunter negative cache: unreachable Haunter instance caches at backend level, not per-tool |
| Config via env vars (`internal/config/config.go`) | Add `HAUNTER_BASE_URL`, `HAUNTER_API_KEY`, `HAUNTER_TIMEOUT`, `HAUNTER_MAX_RETRIES` env vars |

**Cache safety rules:**

- Do **not** cache live security alerts by default. Alert state changes (acknowledged, escalated, closed) make cached alerts stale immediately.
- Distinguish immutable historical data (past findings, closed incidents, coverage snapshots) from mutable incident state (open alerts, in-progress incidents).
- Never share cached results across authorization boundaries. The existing cache key uses `sha256(host)` - the Haunter cache must include `tenant_id`.
- Fail closed on authorization errors. The existing pipeline returns `DispatchResult{IsError: true}` - never serve cached data when auth fails.
- The existing `DispatchResult.FromCache` and `NormalizeResult.FromCache` fields must propagate accurately so agents know data freshness.

## 07 — PRD v1.1 changes

- **ARTEX Integration Architecture:** first-class integration with the existing gateway.
- **MCP Tool Catalog:** read-only contracts for agents.
- **Unified Security Data Model:** versioned assets, findings, events, alerts and incidents.
- **Purple Team Feedback Loop:** evidence-based correlation of authorized assessments with defensive telemetry.
- **Distributed Tracing:** cross-component request and assessment identifiers.
- **AI Governance:** least privilege, auditing, human approval and untrusted-data handling.
- **Security Assessment Coverage:** measured defensive effectiveness with explicit visibility gaps.
- **Standalone Mode:** Haunter remains functional without ARTEX.
- **Gateway Integration Mode:** optional ARTEX adapter.

Retain PostgreSQL-first persistence, modular monolith design and the existing OTP core. Introduce extra infrastructure only when measured workloads justify it.

### Suggested delivery sequence

| Phase | Deliverable | Acceptance gate |
|---|---|---|
| 1 | Versioned data contracts and offline imports | Real OhmZ `ScanRecord` (11 fields) and AnarCry `Finding` (12 fields) fixtures validate; adapter maps to Haunter's internal schema; duplicates handled |
| 2 | Haunter authenticated query API | Tenant isolation, pagination, redaction and audit tests pass. API contract matches what the ARTEX adapter will call |
| 3 | ARTEX `HaunterBackend` adapter implementing `dispatch.Backend` (7 methods) | Existing AnarCry `Subprocess` unaffected. 13 Haunter tools discoverable via `DiscoverTools()`. `ToolCatalog.Validate()` enforces required params (`tenant_id`, etc.) |
| 4 | Multi-backend routing in `main.go` | Both backends registered. Pipeline routes by tool prefix. Per-backend breaker groups, rate limiters and cache keys isolated. No cross-backend interference under failure |
| 5 | Purple Team correlation | Controlled lab: AnarCry findings via ARTEX (`NormalizedFinding` 10 fields) correlated with Haunter defensive telemetry. Assessment ID links the cycle. Detected, undetected and insufficient-telemetry distinguished |
| 6 | Coverage reporting and hardening | Reproducible coverage reports via `haunter_purple_team_report` and `haunter_detection_coverage` tools. Load test with both backends under pipeline concurrency limits (default 4). Failure isolation between backends verified |

## 08 — Product positioning

```text
+-----------------------------------------------------------+
|                EFFRONT SECURITY ECOSYSTEM                 |
+-----------------------------------------------------------+
| OhmZ                  Zig                                 |
| High-Performance Network Scanner                          |
|                                                           |
| AnarCry               Java                                |
| Offensive Security Framework                             |
|                                                           |
| Haunter               Elixir                              |
| Distributed Threat Hunting Engine                         |
|                                                           |
| ARTEX Middleware      Go                                  |
| Security Intelligence MCP Gateway                         |
|                                                           |
| ARTEX AI                                                  |
| AI-driven Security Analysis                               |
+-----------------------------------------------------------+
| Discover. Assess. Detect. Correlate. Improve.               |
+-----------------------------------------------------------+
```

Each product retains an independent repository and release cycle. Integration contracts are explicitly versioned and tested for backward compatibility.

**Haunter — Nothing hides forever.**

## 09 — Sources, assumptions and open decisions

### Sources

- **ARTEX Middleware source code** (Go 1.26, MCP 2025-06-18): `cmd/server/main.go`, `internal/dispatch/backend.go`, `internal/dispatch/subprocess.go`, `internal/dispatch/normalize.go`, `internal/handlers/base.go`, `internal/mcp/server.go`, `internal/mcp/tools.go`, `internal/config/config.go`. All struct fields, interface methods, pipeline steps and configuration defaults verified from source.
- **AnarCry source** (Java 27, v2.5.0): Finding record (12 fields), 44 modules, SARIF v2.1.0 export. The `anarcryFinding` struct in `subprocess.go` mirrors 11 of AnarCry's 12 Finding fields (drops `cweTitle`).
- **OhmZ source** (Zig 0.14.1, v0.7.x): ScanRecord (11 fields), 8 scan types, 45 signatures, JSON/NDJSON/XML/Grepable/Normal output.
- **Haunter PRD v1.1** is the baseline; this document is an integration addendum, not a merged replacement.

### Verified facts

- The `Backend` interface has exactly 7 methods (verified in `backend.go`).
- `NormalizedFinding` has exactly 10 fields (verified in `backend.go`).
- The middleware wires exactly 1 backend via `dispatch.NewSubprocess(...)` in `main.go`.
- 30 tools are registered: 20 individual, 5 compound, 5 utility (verified from `subprocess.go:258-292` `DiscoverTools()`).
- Tool-to-AnarCry-module mapping in `toolModuleMap` (e.g., `scan_sqli` -> `SQLi`, `scan_api` -> `IDOR,MassAssign,GraphQL`).
- Breaker group mapping in `breakerGroupMap` (e.g., `scan_sqli` -> `injection`, `scan_xss` -> `xss`, `scan_recon` -> `recon`).
- Default config: port 9090, 4/sec rate limit, burst 4, 60/min, 4 concurrent scans, 5000 L1 entries, CB threshold 3, CB timeout 60s, CB cooldown 30s, AnarCry timeout 120s, max 3 retries.

### Assumptions requiring validation

- Haunter's authenticated API does not exist yet - it must be designed to satisfy the adapter contract.
- Multi-backend routing is proposed, not implemented. The current `main.go` wires a single `Pipeline` with a single `Backend`.
- The MCP protocol version 2025-06-18 negotiation in `handleInitialize` rejects mismatched versions - Haunter's adapter must comply.
- Performance characteristics of the 11-step pipeline with two backends are unknown. Load testing required before production.

### Open decisions

1. **Multi-backend routing strategy**: Tool prefix routing (`haunter_*` vs `scan_*`), separate pipeline instances, or unified registry with backend metadata?
2. **Cache isolation**: Separate L1/L2 instances per backend, or shared cache with backend-prefixed keys?
3. **Rate limit allocation**: Shared pool with weighted fairness, or independent limiters per backend?
4. **Circuit breaker scope**: Does a Haunter backend failure affect scanner tool availability? (Proposed: no - independent breaker namespaces.)
5. **Authentication model**: Single gateway API key plus per-backend auth tokens, or federated identity?

### Governance

- The MCP catalog, diagrams, governance controls, delivery phases and coverage metrics are proposals, not claims of implemented capabilities.
- All security assessments must be authorized and scoped. Human operators retain control of any active response or assessment action.

*Built for defenders. Powered by effront.*
