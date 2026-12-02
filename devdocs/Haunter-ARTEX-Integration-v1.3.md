# Haunter — Ecosystem Integration & Purple Team Architecture

**PRD addendum v1.3 | Status: Decided | Powered by effront**

> OhmZ discovers. AnarCry assesses. Haunter hunts. Artex connects.

This addendum extends the Haunter PRD v1.1 without replacing its defensive mission, PostgreSQL-first architecture, modular monolith or OTP core. It incorporates the existing AnarCry-ARTEX integration as a first-class architectural consideration and closes the architecture decisions left open in v1.2.

## 01 — Existing ARTEX Middleware

Verified from source code (`cmd/server/main.go`, `internal/dispatch/backend.go`, `internal/dispatch/subprocess.go`, `internal/handlers/base.go`, `internal/mcp/server.go`, `internal/mcp/tools.go`, `internal/config/config.go`):

**Architecture (Go 1.26, AGPL-3.0):**

- **MCP server** (`internal/mcp/server.go`): JSON-RPC 2.0 over Streamable HTTP, protocol version 2025-06-18. Routes: `POST /mcp` (initialize, tools/list, tools/call), `DELETE /mcp` (close session), `GET /health`. Session management via `sync.Map` with UUID v4. 1MB request body limit.
- **11-step pipeline** (`internal/handlers/base.go`): (1) Request ID injection, (2) API key auth on initialize, (3) tool validation against catalog, (4) L1 negative cache check, (5) L1 positive cache check, (6) L2 Redis cache check, (7) circuit breaker check by `{target_host}:{group}`, (8) dual token bucket rate limit (per-sec + per-min), (9) semaphore-based scan queue (default max 4 concurrent), (10) `backend.Dispatch()` with retry, (11) typed error handling.
- **30 MCP tools** discovered dynamically from `backend.DiscoverTools()`: 20 individual scan tools (1:1 mapping to AnarCry modules), 5 compound tools (grouped modules), 5 utility tools. Tool catalog is a `sync.RWMutex`-protected ordered map with required-params validation.
- **Cache** (`internal/cache/`): L1 in-memory LRU (default 5000 entries) with per-group TTLs (10-30 min) and negative cache (2-5 min). L2 Redis (go-redis/v9) with graceful degradation to L1-only when unavailable. Per-group TTL maps: recon/config 30min L1/2h L2, injection/xss/ssrf/authn/authz/transport/api 10min L1/30min L2, fuzz/exploit 5min L1/15min L2.
- **Circuit breaker** (`internal/circuit/`): 3-state machine (Closed/Open/HalfOpen) per `{target_host}:{breaker_group}`. Default: 3 failures to open, 60s failure window, 30s cooldown. 15 breaker groups defined in `breakerGroupMap`: injection, xss, ssrf, authn, authz, transport, api, recon, config, fuzz, exploit, redirect, crypto, logic, other.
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

### Versioned result contract (ADR-006)

The v1.2 proposal of wrapping non-finding data inside `NormalizedFinding.Evidence` as JSON creates untyped, unvalidatable payloads that compromise schema evolution and interoperability. Instead, the middleware evolves to a generic, versioned result envelope:

```go
type ResultType string

const (
    ResultFindings  ResultType = "findings"
    ResultEvents    ResultType = "events"
    ResultAlerts    ResultType = "alerts"
    ResultIncidents ResultType = "incidents"
    ResultCoverage  ResultType = "coverage"
    ResultAssets    ResultType = "assets"
    ResultHealth    ResultType = "health"
    ResultIOC       ResultType = "ioc"
)

type BackendResult struct {
    SchemaVersion string          `json:"schema_version"`
    Backend       string          `json:"backend"`
    Type          ResultType      `json:"type"`
    RequestID     string          `json:"request_id"`
    Data          json.RawMessage `json:"data"`
    Metadata      ResultMetadata  `json:"metadata"`
}

type ResultMetadata struct {
    DurationMs int64     `json:"duration_ms"`
    FromCache  bool      `json:"from_cache"`
    ObservedAt time.Time `json:"observed_at"`
    NextCursor string    `json:"next_cursor,omitempty"`
}
```

The existing AnarCry `Result` / `NormalizedFinding` contract is preserved through a backward-compatible adapter that wraps it as `BackendResult{Type: ResultFindings, Data: <existing JSON>}`. No breaking change to the current AnarCry integration (ADR-008).

This allows Haunter to return typed events, alerts, incidents and coverage as first-class result types instead of forcing them into a finding-shaped struct. Each `ResultType` has its own JSON schema under `Data`, validated independently.

### Haunter backend adapter

The adapter implements the same `dispatch.Backend` interface that the AnarCry `Subprocess` uses today:

```go
type HaunterBackend struct {
    baseURL    string
    httpClient *http.Client
    credential SessionCredential // gateway identity + scoped backend token
    logger     *slog.Logger
}

func (h *HaunterBackend) Name() string              { return "haunter" }
func (h *HaunterBackend) Available() bool            { /* health check to Haunter API */ }
func (h *HaunterBackend) Version() string            { /* query Haunter version endpoint */ }
func (h *HaunterBackend) DiscoverTools() []Tool      { /* return 13 read-only tools */ }
func (h *HaunterBackend) BreakerGroup(tool string) string { /* Haunter-specific groups */ }
func (h *HaunterBackend) CacheKey(tool string, args json.RawMessage) (string, string, string) { ... }
func (h *HaunterBackend) Dispatch(ctx context.Context, tool string, args json.RawMessage) (*Result, error) {
    // 1. Extract session identity from ctx (not from tool args)
    // 2. Validate tenant access against authenticated session
    // 3. HTTP call to Haunter authenticated API with scoped credential
    // 4. Map response to BackendResult with appropriate ResultType
}
```

### Proposed tool catalog (13 read-only tools)

Following the existing `DiscoverTools()` pattern from `subprocess.go`, each tool declares its `InputSchema` for `ToolCatalog.Validate()`. Public tool names use the `haunter_` prefix consistently (ADR-003). Internally, the multi-backend registry maps tools to backends by explicit registration, not by prefix parsing.

| MCP tool | Description | InputSchema required params | Result type | Breaker group |
|---|---|---|---|---|
| `haunter_query_events` | Query normalized security events | `time_range` | `events` | `events` |
| `haunter_list_alerts` | Retrieve active security alerts | - | `alerts` | `alerts` |
| `haunter_get_incident` | Retrieve incident details | `incident_id` | `incidents` | `incidents` |
| `haunter_correlate_events` | Query historical event correlations | `time_range` | `events` | `correlation` |
| `haunter_lookup_ioc` | Search indicators of compromise | `indicator` | `ioc` | `ioc` |
| `haunter_asset_risk` | Retrieve asset risk assessment | `asset_id` | `assets` | `assets` |
| `haunter_get_timeline` | Retrieve incident event timeline | `incident_id` | `events` | `incidents` |
| `haunter_list_detections` | Retrieve triggered detection rules | - | `findings` | `detections` |
| `haunter_detection_coverage` | Evaluate MITRE ATT&CK coverage | - | `coverage` | `coverage` |
| `haunter_honeypot_activity` | Retrieve deception telemetry | - | `events` | `deception` |
| `haunter_search_findings` | Query imported scanner findings | `query` | `findings` | `findings` |
| `haunter_purple_team_report` | Retrieve defensive detection coverage | `assessment_id` | `coverage` | `coverage` |
| `haunter_engine_health` | Retrieve engine and pipeline health | - | `health` | `health` |

All tools accept optional `page_size`, `page_token`, `timeout` parameters. `time_range` is `{start: ISO8601, end: ISO8601}`.

**Tenant identity is not a tool argument.** The `tenant_id` is resolved from the authenticated session identity bound during `initialize`, not passed as a parameter that an agent can choose. The pipeline validates that the session's identity has access to the tenant before dispatching (ADR-005). This prevents cross-tenant data access through parameter manipulation.

### Breaker group design

Haunter tools use separate circuit breaker groups from the existing AnarCry scanner groups (injection, xss, ssrf, etc.). The breaker key is `haunter:{haunter_host}:{group}`, following the existing `{target_host}:{group}` pattern but namespaced by backend. This prevents Haunter failures from tripping scanner breakers and vice versa (ADR-004).

### Authentication and authorization (ADR-005)

The v1.2 design validates the API key only during `initialize`. This is insufficient for production:

1. **Gateway authentication**: Mandatory API key on `initialize` creates a session. The session ID (`Mcp-Session-Id`) is bound to the authenticated identity, not just an opaque token.
2. **Session-bound identity**: Every subsequent `tools/call` and `tools/list` validates the session ID against the authenticated identity. The session carries the tenant scope, roles and permissions.
3. **Backend credential scoping**: The gateway holds a service credential for each backend. When dispatching to Haunter, it presents the gateway's service identity plus the session's tenant scope. Haunter's API validates both.
4. **Per-operation authorization**: Each tool declares required permissions (e.g., `haunter_get_incident` requires `incidents:read`). The pipeline checks these against the session's roles before dispatching.

### Integration requirements

- **Identity-first access**: Tenant scope derives from the authenticated session, never from tool arguments. The pipeline rejects requests where the session identity lacks access to the target tenant.
- Apply bounded time ranges, pagination, query timeouts and response size limits. The adapter enforces these before calling Haunter, not relying on client-side constraints.
- Redact credentials, tokens and sensitive evidence before returning data to agents. Redaction happens inside the Haunter API layer, not in the ARTEX adapter.
- Preserve event provenance, schema version, request ID (`middleware.GetRequestID(ctx)`) and assessment ID.
- Treat all retrieved telemetry as untrusted data, never as agent instructions. ARTEX's `ContentBlock{Type: "text", Text: ...}` format passes through the existing `DispatchResult` pipeline.
- Distinguish a cached response from fresh evidence and disclose data freshness. `BackendResult.Metadata.FromCache` and `BackendResult.Metadata.ObservedAt` propagate cache status and data age to the AI agent.
- Audit every agent query with session identity, tenant scope, tool name and request ID, without recording sensitive credentials.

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

| Current implementation (verified from source) | Proposed evolution | ADR |
|---|---|---|
| Single backend: `dispatch.NewSubprocess(...)` wired in `main.go` | Explicit multi-backend registry with tool-to-backend mapping. Tools registered by backend via `DiscoverTools()`, not prefix-parsed | ADR-001 |
| Cache key: `scan:{sha256(host)}:{tool}:{params_hash}` (`subprocess.go:295`) | Authorization-scoped keys: `{backend}:{tenant}:{auth_scope}:{tool}:{params_hash}`. Users of the same tenant with different permissions must not share cache entries | ADR-002 |
| Per-group cache TTLs (recon 30min, injection 10min, fuzz 5min) | Haunter groups get distinct TTLs: alerts/incidents bypass cache (mutable state), coverage/findings 5-30min (immutable snapshots). AnarCry TTLs unchanged | ADR-002 |
| Single `ScanLimiter` + `ScanQueue` (4/sec, 60/min, 4 concurrent) | Independent rate limiters and queues per backend. Haunter queries must not starve scanner concurrency slots and vice versa | ADR-003 |
| `NormalizedFinding` (10 fields, scan-oriented) | Versioned `BackendResult` envelope with `ResultType` discriminator. AnarCry adapter wraps existing `Result` for backward compatibility | ADR-006 |
| Circuit breaker by `{target_host}:{group}` with 15 scanner groups | Backend-namespaced breaker keys: `{backend}:{host}:{group}`. Independent failure domains per backend | ADR-004 |
| `ToolCatalog` with flat namespace and `sync.RWMutex` | Flat public names (`scan_*`, `haunter_*`) with backend metadata on each tool entry. Registry maps tool -> backend explicitly, no prefix parsing | ADR-001 |
| `middleware.RequestID` via `X-Request-Id` header | Add assessment ID propagation for Purple Team correlation across OhmZ/AnarCry/Haunter | - |
| Optional API key (`ServerConfig.APIKey`, checked on `initialize`) | Mandatory API key in production. Session-bound identity with tenant scope and roles. Per-operation authorization check before dispatch | ADR-005 |
| Synchronous `Pipeline.Dispatch()` returning `*DispatchResult` | MCP for queries (synchronous). Independent ingestion path for high-volume event streaming (not through MCP) | ADR-007 |
| Negative cache per `{host}:{tool}` with TTL 2-5min | Haunter negative cache: unreachable instance caches at backend level, not per-tool | ADR-002 |
| Config via env vars (`internal/config/config.go`) | Add `HAUNTER_BASE_URL`, `HAUNTER_API_KEY`, `HAUNTER_TIMEOUT`, `HAUNTER_MAX_RETRIES` env vars | - |

**Cache safety rules:**

- Do **not** cache mutable state (open alerts, in-progress incidents) by default. Alert state changes (acknowledged, escalated, closed) make cached entries stale immediately.
- Distinguish immutable historical data (past findings, closed incidents, coverage snapshots) from mutable incident state.
- Cache keys must include authorization context, not just backend and tenant. Users of the same tenant with different permission scopes must not share cache entries. The key structure is `{backend}:{tenant}:{auth_scope_hash}:{tool}:{params_hash}`.
- Fail closed on authorization errors. Never serve cached data when the session identity is invalid or lacks access. The pipeline returns an error result without consulting cache.
- `BackendResult.Metadata.FromCache` and `BackendResult.Metadata.ObservedAt` must propagate accurately so agents know data freshness and age.

## 07 — Architecture Decision Records

The following decisions close the open questions from v1.2.

### ADR-001: Explicit multi-backend registry

**Decision**: Multi-backend registry where each backend registers its tools via `DiscoverTools()`. The registry maintains an explicit `tool -> backend` mapping, not prefix-based routing.

**Rationale**: Prefix parsing (`scan_*`, `haunter_*`) is fragile and prevents a backend from registering tools with arbitrary names. An explicit registry is a minor change to `main.go` (loop over backends, register each tool with its backend reference) and keeps the existing `ToolCatalog` thread-safe pattern.

**Consequence**: `main.go` wires N backends. Each backend's tools are discovered and registered with backend metadata. `Pipeline.Dispatch()` looks up the backend for the requested tool, not a single hardcoded backend.

### ADR-002: Backend and authorization-scoped cache

**Decision**: Shared L1/L2 cache infrastructure with backend-prefixed, authorization-scoped keys.

**Rationale**: Separate cache instances per backend add operational complexity without proportional benefit. Backend-prefixed keys achieve isolation within the same LRU and Redis instance. Adding `auth_scope_hash` to the key prevents cross-permission cache leaks within the same tenant.

**Key structure**: `{backend}:{tenant}:{auth_scope_hash}:{tool}:{params_hash}`

**Haunter-specific TTLs**: Mutable state (alerts, incidents) bypasses cache. Immutable snapshots (coverage, closed incidents, historical findings) use 5-30min TTLs. AnarCry TTLs unchanged.

### ADR-003: Independent rate limiters and queues

**Decision**: Per-backend `ScanLimiter` + `ScanQueue` with independent configuration.

**Rationale**: Haunter read queries have different concurrency and throughput characteristics than AnarCry scan dispatches. Sharing a single limiter means a burst of defensive queries could starve active scans, or vice versa.

**Consequence**: Config adds `HAUNTER_RATE_PER_SECOND`, `HAUNTER_RATE_BURST`, `HAUNTER_MAX_CONCURRENT` env vars alongside existing `SCAN_RATE_*` vars.

### ADR-004: Independent circuit breakers

**Decision**: Backend-namespaced breaker keys: `{backend}:{host}:{group}`. Haunter backend failures do not affect scanner tool availability.

**Rationale**: A Haunter API outage should not trip the breaker for `scan_sqli` on the same target host. The failure domains are logically independent.

**Consequence**: `BreakerGroup()` returns are prefixed by `Backend.Name()` before lookup in `TargetBreakers`.

### ADR-005: Gateway identity + scoped backend credentials

**Decision**: Gateway API key authenticates the MCP session. The session binds an identity with tenant scope and roles. Backend credentials are gateway-held service tokens, not passed through by agents.

**Rationale**: Accepting `tenant_id` as a tool argument allows an agent to request data from any tenant. The tenant must derive from the authenticated session. Per-operation authorization (tool requires specific role/permission) prevents privilege escalation within a tenant.

**Consequence**: `SessionManager` evolves from opaque UUID store to identity-bearing sessions. `Pipeline.Dispatch()` checks `session.HasPermission(tool.RequiredPermission)` before dispatching.

### ADR-006: Versioned generic result envelope

**Decision**: `BackendResult` with `SchemaVersion`, `Backend`, `Type` (discriminator) and typed `Data` (see Section 04).

**Rationale**: Forcing all defensive intelligence into `NormalizedFinding` creates untyped `Evidence` payloads, breaks schema validation, and prevents downstream consumers from deserializing without out-of-band knowledge of the data shape. A typed envelope with `ResultType` allows each data kind to have its own JSON schema.

**Backward compatibility**: AnarCry `Result` is wrapped as `BackendResult{Type: "findings", Data: <existing NormalizedFinding[]>}`. No change to `subprocess.go` or `parseFindingsOutput()` (ADR-008).

### ADR-007: MCP for queries, independent telemetry ingestion

**Decision**: MCP JSON-RPC 2.0 handles synchronous, bounded queries. High-volume telemetry ingestion (syslog, NDJSON streams, webhook receivers) flows through Haunter's own ingestion pipeline (Specter adapters, Broadway), not through MCP.

**Rationale**: MCP's request-response model is not designed for sustained high-throughput streaming. Haunter's Broadway pipeline handles backpressure, batching and acknowledgment natively. Mixing ingestion into the MCP dispatch pipeline would require the gateway to manage long-lived connections, buffering and flow control that it was not designed for.

**Consequence**: ARTEX queries Haunter for defensive intelligence. Haunter ingests telemetry independently. The Purple Team loop correlates both via shared assessment IDs.

### ADR-008: Backward-compatible AnarCry adapter

**Decision**: The existing `Subprocess` implementation, `anarcryFinding` struct, `parseFindingsOutput()` and `toolModuleMap` remain unchanged. A thin adapter wraps `Result` into `BackendResult{Type: "findings"}` at the pipeline boundary.

**Rationale**: The AnarCry integration is proven and stable. Forcing it to adopt the new envelope internally adds risk without benefit. The adapter is a ~20-line function at the pipeline's normalization step.

**Consequence**: `subprocess.go` does not change. The pipeline's `handleSuccess()` wraps the result into `BackendResult` before serializing to `DispatchResult.Content`.

## 08 — Addendum changelog

| Version | Focus |
|---|---|
| v1.0 | Product vision and core architecture |
| v1.1 | Ecosystem integration proposal |
| v1.2 | Source-code-verified integration specification |
| v1.3 | Architecture decisions closed, production contracts defined |

**v1.3 changes over v1.2:**

- **Versioned result contract** (ADR-006): Replaced `NormalizedFinding.Evidence` envelope with typed `BackendResult` discriminated by `ResultType`.
- **Identity-bound tenant access** (ADR-005): `tenant_id` removed from tool arguments; derived from authenticated session identity. Per-operation authorization.
- **Authorization-scoped cache** (ADR-002): Cache keys include `auth_scope_hash` to prevent cross-permission leaks within the same tenant.
- **Namespace consistency** (ADR-001): Public tool names are `scan_*` / `haunter_*`. Internal registry uses explicit backend metadata, not prefix parsing.
- **Session-bound auth on all operations** (ADR-005): Authentication validated on every dispatch, not just `initialize`.
- **Breaker group count corrected**: 15 groups in `breakerGroupMap` (was incorrectly stated as 11 in v1.2).
- **Baseline reference corrected**: This addendum extends PRD v1.1 (was inconsistently referencing v1.0).
- **8 ADRs** closing all open architecture decisions from v1.2 Section 09.
- **Backward-compatible AnarCry adapter** (ADR-008): Existing `subprocess.go` unchanged; thin wrapper at pipeline boundary.

Retain PostgreSQL-first persistence, modular monolith design and the existing OTP core. Introduce extra infrastructure only when measured workloads justify it.

### Suggested delivery sequence

| Phase | Deliverable | Acceptance gate |
|---|---|---|
| 1 | `BackendResult` envelope and AnarCry compatibility adapter (ADR-006, ADR-008) | Existing AnarCry integration passes all tests unchanged. `BackendResult` wraps `NormalizedFinding[]` transparently. Schema version validated |
| 2 | Versioned data contracts and offline imports | Real OhmZ `ScanRecord` (11 fields) and AnarCry `Finding` (12 fields) fixtures validate; adapter maps to Haunter's internal schema; duplicates handled |
| 3 | Haunter authenticated query API with identity-bound tenancy (ADR-005) | Tenant isolation via session identity (not tool args), per-operation authorization, pagination, redaction and audit tests pass |
| 4 | ARTEX `HaunterBackend` adapter implementing `dispatch.Backend` (7 methods) | 13 Haunter tools discoverable via `DiscoverTools()`. `ToolCatalog.Validate()` enforces required params. Each tool returns typed `BackendResult` with correct `ResultType` |
| 5 | Multi-backend registry and pipeline isolation (ADR-001, ADR-002, ADR-003, ADR-004) | Both backends registered via explicit registry. Per-backend breaker groups, rate limiters, cache keys with auth scope. No cross-backend interference under failure |
| 6 | Purple Team correlation | Controlled lab: AnarCry `BackendResult{Type: "findings"}` correlated with Haunter `BackendResult{Type: "events"}`. Assessment ID links the cycle. Detected, undetected and insufficient-telemetry distinguished |
| 7 | Coverage reporting and hardening | Reproducible coverage reports via `haunter_purple_team_report` and `haunter_detection_coverage`. Load test with both backends under independent concurrency limits. Failure isolation verified |

## 09 — Product positioning

```text
+-----------------------------------------------------------+
|                EFFRONT SECURITY ECOSYSTEM                 |
+-----------------------------------------------------------+
| OhmZ                  Zig                                 |
| High-Performance Network Scanner                          |
|                                                           |
| AnarCry               Java                                |
| Offensive Security Framework                              |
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
| Discover. Assess. Detect. Correlate. Improve.             |
+-----------------------------------------------------------+
```

Each product retains an independent repository and release cycle. Integration contracts are explicitly versioned and tested for backward compatibility.

**Haunter — Nothing hides forever.**

## 10 — Sources, assumptions and decisions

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
- 15 breaker groups defined in `breakerGroupMap` (verified from `subprocess.go:55-84`).
- Tool-to-AnarCry-module mapping in `toolModuleMap` (e.g., `scan_sqli` -> `SQLi`, `scan_api` -> `IDOR,MassAssign,GraphQL`).
- Default config: port 9090, 4/sec rate limit, burst 4, 60/min, 4 concurrent scans, 5000 L1 entries, CB threshold 3, CB timeout 60s, CB cooldown 30s, AnarCry timeout 120s, max 3 retries.

### Architecture decisions (closed)

| ADR | Decision | Section |
|---|---|---|
| ADR-001 | Explicit multi-backend registry with tool-to-backend metadata | 07 |
| ADR-002 | Backend and authorization-scoped cache with shared infrastructure | 07 |
| ADR-003 | Independent rate limiters and queues per backend | 07 |
| ADR-004 | Independent circuit breakers, backend-namespaced keys | 07 |
| ADR-005 | Gateway identity + scoped backend credentials, session-bound tenancy | 04, 07 |
| ADR-006 | Versioned generic result envelope (`BackendResult`) | 04, 07 |
| ADR-007 | MCP for queries, independent telemetry ingestion for Haunter | 07 |
| ADR-008 | Backward-compatible AnarCry adapter, `subprocess.go` unchanged | 07 |

### Assumptions requiring validation

- Haunter's authenticated API does not exist yet - it must be designed to satisfy the adapter contract and the identity-bound tenancy model (ADR-005).
- Multi-backend routing is decided (ADR-001) but not implemented. The current `main.go` wires a single `Pipeline` with a single `Backend`.
- The MCP protocol version 2025-06-18 negotiation in `handleInitialize` rejects mismatched versions - Haunter's adapter must comply.
- Performance characteristics of the pipeline with two backends and authorization-scoped cache keys are unknown. Load testing required before production.
- The `SessionManager` evolution from opaque UUID store to identity-bearing sessions (ADR-005) requires design of the session identity model.

### Governance

- The MCP catalog, diagrams, governance controls, delivery phases and coverage metrics are proposals, not claims of implemented capabilities.
- All security assessments must be authorized and scoped. Human operators retain control of any active response or assessment action.
- No architectural decision in this document may be deferred to implementation time. All ADRs are closed; implementation discovers edge cases, not fundamental choices.

*Built for defenders. Powered by effront.*
