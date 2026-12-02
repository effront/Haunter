# HAUNTER — Product Requirements Document

> **Distributed Threat Hunting & Security Intelligence Engine**  
> Written in Elixir — powered by [effront](https://github.com/effront)  
> *Nothing hides forever.*

| Field | Value |
|---|---|
| Document version | 1.1 |
| Status | Proposed — pending maintainer approval |
| Date | 2026-11-29 |
| Product | Haunter |
| Owner | Effront |
| License proposal | AGPL-3.0 |
| Primary language | Elixir / Erlang OTP |
| Target audience | Security engineers, SOC analysts, threat hunters, infrastructure operators, Purple Team practitioners |
| Initial delivery | Self-hosted, Linux-first, single-node CLI and event engine |

## 1. Executive summary

Haunter is an open-source defensive security platform that ingests, normalizes, enriches and correlates security telemetry to produce actionable, explainable detections. Its purpose is to help operators identify suspicious activity, investigate historical events, understand exposure context and measure defensive coverage without building a second offensive scanner.

Haunter complements OhmZ (network discovery, Zig, v0.7.x) and AnarCry (application security testing, Java 27, v2.5.0). It consumes their outputs as asset observations and vulnerability findings, respectively. Neither scanner output is proof of an intrusion. The engine must preserve this distinction throughout scoring, reporting and visualization.

The first release prioritizes a reliable local event pipeline and deterministic detection rules. Distributed processing, deception, advanced correlation and the web interface are subsequent milestones. A full enterprise SIEM, endpoint agent and automated containment suite are explicitly not initial objectives.

### 1.1 Product vision

Build a transparent, composable threat hunting engine that makes OTP process isolation, supervision, bounded concurrency and failure recovery central to the security data plane.

### 1.2 Problem statement

Small security teams and self-hosted infrastructure operators often have fragmented logs, disconnected assessment results, noisy alerts and limited resources for commercial security tooling. Investigations require manually joining events, assets and findings. Existing tools may be appropriate but introduce deployment complexity or operational overhead. Haunter aims to provide a focused, reproducible workflow for collecting and correlating these signals.

### 1.3 Value proposition

- **Defensive intelligence:** detect and investigate suspicious behavior using explainable rules and event context.
- **Unified evidence:** correlate infrastructure inventory, authorized assessment findings and runtime telemetry without conflating them.
- **Operational resilience:** tolerate malformed inputs, slow consumers and isolated component failures.
- **Local-first:** self-hosted deployment, no mandatory external AI service or telemetry upload.
- **Extensibility:** documented event schemas, versioned rules and integration contracts.
- **Reproducibility:** replay historical evidence with pinned rule versions and deterministic results.

## 2. Ecosystem and boundaries

```text
EFFRONT SECURITY ECOSYSTEM
|
+-- OhmZ       [Zig]     Network discovery and fingerprinting
+-- AnarCry    [Java]    Offensive and application security testing
+-- Haunter    [Elixir]  Defensive detection and security intelligence
```

**OhmZ discovers. AnarCry tests. Haunter hunts.**

| Capability | OhmZ | AnarCry | Haunter |
|---|---|---|---|
| Network discovery and service fingerprinting | Primary (8 scan types, 16+ protocol probes, 45 sigs, OS fingerprinting) | Partial (InfraModule port scan, SSH/Redis/Docker fingerprint) | Import only |
| Web/API vulnerability testing | - | Primary (44 modules, OAST, WAF evasion for 15 providers) | Import only |
| Vulnerability evidence and assessment exports | JSON, NDJSON, XML (nmap-compat), Grepable | JSON, SARIF v2.1.0, Markdown, HackerOne, Bugcrowd | Normalize and contextualize |
| Knowledge base and CWE/CVSS enrichment | - | Primary (47 entries, 2329 payloads, 282 CVEs, CVSS v3.1) | Consume KB metadata for context |
| Runtime event collection | - | - | Primary |
| Detection and temporal correlation | - | - | Primary |
| Incident triage and historical replay | - | - | Primary |
| Deception telemetry | - | - | Planned |
| Continuous defensive monitoring | - | - | Primary |

### 2.1 Source baseline

#### OhmZ (v0.7.x, Zig 0.14.1, AGPL-3.0)

Verified from source code (`src/output.zig`, `src/banner.zig`, `src/cli.zig`, `README.md`, `PHASE8_ROADMAP.md`):

- **Scan types (implemented):** SYN (-sS), Connect (-sT), FIN (-sF), XMAS (-sX), NULL (-sN), ACK (-sA), Window (-sW), UDP (-sU). Planned: SCTP INIT/COOKIE-ECHO, Idle/Zombie, IP Protocol.
- **Detection:** 16 protocol probes (HTTP, SSH, TLS/SSL, FTP, SMTP, MySQL, PostgreSQL, Redis, Memcached, MongoDB, MQTT, AMQP, RDP, SMB, DNS, LDAP, Kerberos, MSRPC, NetBIOS, XMPP, SOCKS5, FastAPI), 45 data-driven signatures via `@embedFile`, OS fingerprinting (-O), script scanning (-sC), traceroute.
- **Output formats:** JSON (-oJ), NDJSON, XML nmap-compat (-oX), Grepable (-oG), Normal text (-oN), all-at-once (-oA). Merge tool for distributed shards.
- **ScanRecord fields** (from `src/output.zig`): `ip` (u32), `port` (u16), `protocol` (string), `status` (open/closed/filtered), `service` (optional string), `version` (optional string), `extra` (optional string), `tls` (bool), `scripts` (optional string), `rtt_us` (u64, microseconds), `timestamp` (i64).
- **Architecture:** Stateless SYN cookies (SipHash-2-4), BlackRock target randomization, raw AF_PACKET/io_uring/raw socket backends, lock-free atomic counters on TX/RX/UI threads, 256-bucket sliding window throttle.
- **Performance targets:** >=100K pps (AF_PACKET), >=500K pps (io_uring), <50MB RSS, <5MB static binary, zero runtime deps.
- **Platforms:** Linux (Tier 1), Windows/macOS (Tier 2), ARM (Tier 3).
- **Phase 8 planned:** IPv6 (requires u32->IpAddr refactor across 13 source files), SCTP, io_uring connect engine, evasion techniques (decoy, fragmentation, TTL, source port), multi-NIC, comptime+WASM plugin system.
- **SECURITY.md note:** Supported versions table lists "0.1.x" but current release is 0.7.x - requires update before Haunter references it.

#### AnarCry (v2.5.0, Java 27, Gradle 9.x, AGPL-3.0)

Verified from source code (`build.gradle`, `README.md`, `SECURITY.md`, `docs/PRD-master.md`, scanner source tree):

- **Scanner modules (44 total):** 5 crypto/infra (TLS, Headers, HSTS, JWT with 8 probes, PQC), 39 web (SQLi, XSS, LFI, CmdInject, CORS, OAuth, OpenRedirect, SSRF, GraphQL, CRLF, XXE, SSTI, IDOR, HostHeader, Actuator, MassAssign, CachePoisoning, ReqSmuggling with CL.TE/TE.CL/H2.CL/H2.TE, CSRF, Secrets 17 patterns, NoSQLi, Deserialization, SubTakeover, WebSocket, ProtoPollution, CloudMisconfig, RaceCondition, FileUpload, RateLimit, Clickjacking, ErrorDisclosure, FrameworkConfig, DomSinks, JsAnalyzer, EmailSec, Clerk, BackendLiveness, Crawler, Infra). OAST infrastructure (OastServer + OastCorrelator).
- **Finding record** (from `model/Finding.java`): 12 fields - `module`, `endpoint`, `title`, `severity` (CRITICAL/HIGH/MEDIUM/LOW/INFO), `evidence`, `impact`, `reproduction`, `recommendation`, `cweId`, `cweTitle`, `cvssVector`, `cvssScore`. Deduplication key: `module|endpoint|title`. Suppression via `.anarcry-ignore.json`.
- **Export formats:** Markdown+JSON, HackerOne (KB-enriched), Bugcrowd (VRT-mapped), JSON-only, SARIF v2.1.0 with CWE/CVSS mapping.
- **Knowledge base:** 47 entries in `knowledge_base.json` (synced from `knowledge-base/*.md` at build time via Gradle task), 2329 payloads, 282 real-world CVEs, VRT IDs, CWE IDs, CVSS v3.1 vectors. 29 modules load payloads dynamically via `filteredPayloads()`.
- **Pipeline:** Phase 1 (Crawler blocking) -> Phase 1.5 (WAF detection, 15 provider signatures, challenge solver) -> Phase 2 (parallel modules, 4 threads, 180s timeout, circuit breaker) -> Phase 3 (ExploitOrchestrator with FindingValidator, opt-in).
- **WAF evasion:** 15 vendor signatures (Cloudflare, Akamai, AWS WAF, Vercel, DataDome, Imperva, etc.), 5+ bypass strategies, ChallengeSolver (Playwright headless + CDP), circuit breaker per module.
- **Auth subsystem:** 4 auth types (NONE, JWT, COOKIE, BEARER), AUTO mode with provider detection (Firebase, Auth0, Supabase, Keycloak, OIDC, Form), credential harvesting, token refresh lifecycle.
- **Additional tools:** API Client (Bruno-inspired with 12 auth modes, GraalJS scripting, collection runner), HTTP Fuzzer (4 attack types, 14 processors), DB Explorer (7 JDBC drivers + MongoDB + Redis), FTP Explorer.
- **UI:** TUI (Lanterna), GUI (Swing + FlatLaf), headless CLI mode.
- **SECURITY.md note:** Supported versions table lists "1.x" but current release is 2.5.0 - requires update. Scope enforcement via `ScanConfig.isInScope()`. Non-destructive contribution policy. Contact: security@effront.gg.

Both projects are under active development. Exact JSON schemas must still be validated against representative output fixtures before adapter implementation, but the field structures above are verified from source code.

### 2.2 Ecosystem security posture

Both sibling projects follow a consistent security pattern that Haunter should align with:

- **Vulnerability reporting:** Private email to security@effront.gg, 48h initial response, severity-based resolution timeline. No public GitHub issues for security vulnerabilities.
- **Safe harbor:** Consistent policy across OhmZ and AnarCry for responsible disclosure.
- **Ethical use:** Both tools require written authorization before use. AnarCry enforces scope via `ScanConfig.isInScope()`. OhmZ supports `--exclude` lists and rate limiting.
- **Code quality CI:** OhmZ uses `zig fmt` + unit tests. AnarCry uses SpotBugs+FindSecBugs (SAST), Checkstyle, PMD, Spotless (formatting), JUnit 5. Haunter should adopt equivalent Elixir tooling (`mix format`, Credo, Dialyzer, ExUnit).
- **License:** All three tools under AGPL-3.0.
- **Non-destructive contribution:** AnarCry SECURITY.md requires scanner modules to be "read-only and non-destructive" with payloads "detection-only, not exploitation". Haunter must maintain this principle for any detection content that references AnarCry findings.

### 2.3 Non-goals

- Reimplementing packet scanning, web exploitation, fuzzing, OAST or offensive validation.
- Building a kernel-level EDR, antivirus, packet capture engine or malware sandbox.
- Automatic blocking, account disablement, destructive response or active retaliation.
- Internet-wide scanning or monitoring systems without authorization.
- Claiming complete Sigma, ATT&CK, STIX or TAXII support before compatibility testing.
- Enterprise multitenancy, compliance certification, hosted SaaS or unlimited throughput in v0.1.
- Autonomous AI decision-making or treating a model output as verified evidence.

## 3. Users and jobs to be done

| Persona | Primary job | Success signal |
|---|---|---|
| Security engineer | Ingest infrastructure and application logs | Events become searchable with consistent fields |
| Threat hunter | Investigate suspicious behavior and test hypotheses | Evidence can be queried and replayed |
| SOC analyst | Triage and correlate alerts | Duplicate alerts are grouped with understandable evidence |
| Purple Team engineer | Compare authorized assessment activity with defensive signals | Coverage report shows observed, detected and unobserved test cases |
| Infrastructure operator | Run a reliable self-hosted deployment | Clear health, queue and resource indicators |
| Rule contributor | Author and validate detection rules | Rules pass deterministic fixture tests before activation |
| Security manager | Understand risk and remediation priorities | Reports distinguish exposure, alerts and confirmed incidents |

## 4. Scope and prioritization

Priority definitions: P0 = release blocker; P1 = important after foundational delivery; P2 = optional/advanced. All requirements below are proposed, not implemented.

| Capability | Priority | First target |
|---|---|---|
| CLI, configuration, event envelope, local persistence | P0 | v0.1 |
| JSON/NDJSON ingestion, basic deterministic rules, replay | P0 | v0.1 |
| Linux syslog/journald and HTTP access adapters | P0 | v0.2 |
| Rule lifecycle, Sigma subset, ATT&CK metadata | P0 | v0.3 |
| Windowed correlation and incidents | P1 | v0.4 |
| Isolated deception telemetry and canaries | P1 | v0.5 |
| Phoenix LiveView and authenticated roles | P1 | v0.6 |
| OhmZ / AnarCry adapters and exposure context | P1 | v0.7 |
| Distributed workers and production hardening | P1 | v1.0 |
| Windows, Docker, Kubernetes sources | P2 | after core adapters; incremental |
| ClickHouse, durable external broker, HA | P2 | benchmark-driven |
| Statistical anomaly detection and richer STIX/TAXII | P2 | after v1.0 or separately scoped |

## 5. Functional requirements and acceptance criteria

### 5.1 SPECTER — Event ingestion

| ID | Requirement | Acceptance criteria |
|---|---|---|
| ING-01 | Read JSON and NDJSON files incrementally | A valid fixture imports without loading the entire file; invalid lines are counted and quarantined with reason |
| ING-02 | Normalize source-specific events into a versioned envelope | Required fields validate; source and original event reference are preserved |
| ING-03 | Bound message size, queue depth and concurrency | Oversized events are rejected; overload does not cause unbounded memory growth |
| ING-04 | Support local file checkpoints | Restart resumes from committed checkpoint; replayed records do not create duplicate events |
| ING-05 | Support Linux syslog and journald export | Fixture events preserve source, timestamp, hostname and message; malformed timestamps are flagged |
| ING-06 | Support authenticated HTTP ingestion | Missing or invalid credentials are rejected; accepted requests return a documented acknowledgement |
| ING-07 | Expose source health and error counters | Operator can inspect input rate, rejected events, lag and last successful ingestion |
| ING-08 | Add Windows event export, Docker and Kubernetes audit adapters | Each adapter has valid, malformed and redacted fixtures; permissions are documented |

Acknowledgement semantics: an event is accepted only after durable commit. File sources advance checkpoints after commit. Network producers must retry on transient failure. UDP syslog, if enabled later, is explicitly best effort and cannot promise lossless ingestion.

### 5.2 PHANTOM — Detection rule engine

| ID | Requirement | Acceptance criteria |
|---|---|---|
| DET-01 | Evaluate declarative equality, membership, existence and bounded pattern predicates | Fixture matches and non-matches return expected outcomes |
| DET-02 | Support boolean AND/OR/NOT and typed field resolution | Invalid types or unknown operations fail validation before activation |
| DET-03 | Version rules and track rule hash | Each alert references the exact active version and content hash |
| DET-04 | Produce explainable alerts | Output includes matched predicates, event IDs, rule ID, severity and confidence |
| DET-05 | Provide rule validation and fixture execution CLI | Invalid rules return nonzero exit status and actionable errors |
| DET-06 | Support a documented Sigma subset | Compatibility matrix lists supported constructs; unsupported constructs fail explicitly |
| DET-07 | Attach ATT&CK technique references | References are metadata; missing mappings never imply unsupported coverage claims |
| DET-08 | Reload rules atomically | New version applies to subsequent events; failed reload preserves last valid rule set |
| DET-09 | Support scoped suppressions with expiration | Suppressed matches remain auditable; expired suppression stops applying |

Rule execution is data-driven. Arbitrary Elixir evaluation, shell execution, unrestricted regex and untrusted runtime plugins are excluded. Regex must have bounded input, vetted patterns and execution limits or a safe engine.

### 5.3 SHADOW — Behavioral analysis

| ID | Requirement | Acceptance criteria |
|---|---|---|
| BEH-01 | Detect threshold-based authentication anomalies | Synthetic repeated failed logins within a configured window produce one grouped alert |
| BEH-02 | Maintain bounded per-entity baselines | State is limited by TTL and cardinality; insufficient samples are reported |
| BEH-03 | Identify unusual event frequency and new observations | Detection includes baseline statistics and time window; no automatic incident confirmation |
| BEH-04 | Provide analyst feedback labels | False positives and accepted exceptions are recorded separately from original evidence |

Start with deterministic thresholds. Statistical baselines are later features with explicit cold-start, seasonality, drift and false-positive tests.

### 5.4 WRAITH — Threat intelligence enrichment

| ID | Requirement | Acceptance criteria |
|---|---|---|
| INT-01 | Import authorized local IOC lists | IP, domain and hash indicators are normalized and deduplicated |
| INT-02 | Track provenance, confidence, validity and expiry | Expired indicators do not trigger active matches; provenance appears in evidence |
| INT-03 | Match indicators against normalized fields | Fixtures verify exact matches and prevent substring false positives |
| INT-04 | Enrich with cached CVE metadata | Missing external data produces unknown status, not an invented score |
| INT-05 | Add optional STIX/TAXII connectors | Supported object types and collection permissions are documented and tested |

External enrichment is opt-in, rate-limited and cached. Sensitive internal identifiers are not sent to third-party services without explicit configuration. No external provider is required for core detection.

### 5.5 NIGHTMARE — Correlation engine

| ID | Requirement | Acceptance criteria |
|---|---|---|
| COR-01 | Group events by configurable entity keys and time windows | Synthetic sequence produces expected correlation; unrelated hosts remain separate |
| COR-02 | Support threshold and ordered sequence correlation | Out-of-order, duplicate and missing-event fixtures produce documented outcomes |
| COR-03 | Handle event-time and late arrivals | Watermark and lateness policy are explicit; late events are counted and retained |
| COR-04 | Persist correlation progress | Process restart rebuilds state or restores checkpoint without duplicate incidents |
| COR-05 | Cap high-cardinality state | TTL, maximum keys and eviction telemetry prevent unbounded growth |
| COR-06 | Group related alerts into candidate incidents | Incident records list all contributing alerts and correlation reason |

Default correlation window proposal: 5 minutes, allowed lateness 60 seconds; both configurable per rule. Late events outside the watermark remain available for offline replay rather than silently modifying closed incidents.

### 5.6 POLTERGEIST / MIRAGE — Deception

| ID | Requirement | Acceptance criteria |
|---|---|---|
| DEC-01 | Deploy isolated low-interaction decoy HTTP services | Synthetic interaction generates telemetry; service has no privileged execution path |
| DEC-02 | Create and track internal canary tokens | Authorized test trigger is correlated to its token ID; tokens can expire or be revoked |
| DEC-03 | Manage decoy lifecycle and ownership | Operator can enable, disable and inspect deployment status and approved network boundary |
| DEC-04 | Collect minimal interaction metadata | Sensitive fields are redacted; no actual credentials, arbitrary command execution or outbound pivoting |
| DEC-05 | Integrate additional protocol decoys only after isolation tests | Network egress denial, resource caps and non-root execution are verified |

Decoys must never proxy traffic to real systems or execute visitor-supplied commands. Run separately from the primary application, with denied outbound network access by default. No real secrets or production data in decoys.

### 5.7 ECLIPSE — Incidents and alert management

| ID | Requirement | Acceptance criteria |
|---|---|---|
| INC-01 | Maintain alert and incident states | New, acknowledged, investigating, resolved and dismissed transitions are audited |
| INC-02 | Assign incidents to analysts | Authorized actor may change assignee; previous assignment remains in history |
| INC-03 | Attach notes and evidence references | Evidence cannot be silently overwritten; changes preserve authorship and time |
| INC-04 | Provide notification routing | Configured webhook receives redacted summary; retries are bounded and idempotent |
| INC-05 | Export investigation reports | JSON and Markdown include source events, rule version, timeline and analyst disposition |

### 5.8 ORACLE — Risk and exposure context

| ID | Requirement | Acceptance criteria |
|---|---|---|
| RSK-01 | Maintain asset inventory and criticality | Assets have stable identity and owner; ambiguous IP/domain matches are not auto-merged |
| RSK-02 | Preserve CVSS, confidence and operational priority independently | An imported CVSS score does not automatically establish incident severity |
| RSK-03 | Enrich alerts with known exposure | Example alert references relevant asset and finding with timestamp and provenance |
| RSK-04 | Explain prioritization | Each factor and formula version are included; missing data is marked unknown |

### 5.9 GRAVEYARD — Storage and retention

| ID | Requirement | Acceptance criteria |
|---|---|---|
| STO-01 | Persist normalized events, alerts and rule versions | Restart preserves accepted data |
| STO-02 | Deduplicate by source-scoped idempotency key | Duplicate delivery does not increase unique event or alert count |
| STO-03 | Query by source, time, asset and event type | Pagination and bounded time ranges are enforced |
| STO-04 | Apply retention and deletion policies | Expired partitions are removed subject to authorized investigation holds |
| STO-05 | Backup and restore configuration and evidence | Restore drill validates record counts and integrity checks |

### 5.10 REVENANT — Replay and investigation

| ID | Requirement | Acceptance criteria |
|---|---|---|
| REP-01 | Replay an immutable event selection against pinned rules | Same input and rule versions produce equivalent semantic detections |
| REP-02 | Compare candidate rules with active rules | Report shows new, removed and unchanged matches |
| REP-03 | Isolate replay from live alerting | Replay writes to separate run namespace; no real notifications by default |
| REP-04 | Track replay lineage | Run records include input manifest, rule hashes and time policy |

### 5.11 WATCHTOWER — CLI and dashboard

| ID | Requirement | Acceptance criteria |
|---|---|---|
| UI-01 | Provide CLI commands and machine-readable output | Commands have help, exit codes and JSON mode |
| UI-02 | Display source status, queue depth and alert counts | Dashboard updates without full page reload and indicates stale data |
| UI-03 | Provide event exploration and timeline | Analyst can filter, paginate and inspect redacted evidence |
| UI-04 | Provide authenticated incident workflow | Role permissions enforced server-side, including LiveView events |
| UI-05 | Provide rule management and replay UI | Candidate rules can be tested before activation; audit records are retained |
| UI-06 | Support accessibility | Keyboard navigation, labels, contrast and non-color-only severity indicators |

## 6. User stories

| ID | As a... I want... so that... | Acceptance scenario | Priority |
|---|---|---|---|
| US-01 | Operator: import local NDJSON so I can start without agents | Given valid and invalid lines, when importing, then valid events persist and failures are summarized | P0 |
| US-02 | Analyst: filter events so I can investigate a host | Given two hosts, when filtering one, then only its events appear | P0 |
| US-03 | Rule author: test a candidate rule offline so I avoid noisy deployments | Given positive and negative fixtures, when testing, then expected matches and failures are displayed | P0 |
| US-04 | Analyst: see matched predicates so I understand why an alert exists | Given a matched event, when opening alert details, then evidence and pinned rule version appear | P0 |
| US-05 | Operator: restart ingestion safely so I do not lose committed events | Given interrupted processing, when restarting, then committed events persist and duplicate records are ignored | P0 |
| US-06 | Operator: see backpressure so I can handle traffic spikes | Given a slow consumer, when queue reaches its cap, then ingestion throttles/rejects with metrics | P0 |
| US-07 | Rule author: import supported Sigma rules so I reuse existing detections | Given a supported fixture, when importing, then compiled rule passes tests; unsupported features are rejected | P1 |
| US-08 | Hunter: correlate authentication failures and subsequent success so I can investigate a suspicious sequence | Given synthetic events for one identity and unrelated events for another, then only the intended sequence correlates | P1 |
| US-09 | Hunter: match local IOCs so I can enrich suspicious activity | Given an expired and an active IOC, then only the active indicator matches | P1 |
| US-10 | Analyst: suppress known benign alerts temporarily so I reduce noise | Given an approved exception, then matches are suppressed until expiry and remain auditable | P1 |
| US-11 | Analyst: acknowledge and assign incidents so work is coordinated | Given an incident, when assigned by an authorized user, then history includes actor and timestamp | P1 |
| US-12 | Purple Team engineer: import authorized AnarCry findings so I can add vulnerability context | Given a SARIF or native JSON finding export, then each Finding (module, endpoint, severity, cweId, cvssVector, cvssScore) links to an asset by host extraction but creates no intrusion alert by itself; reproduction and evidence fields are redacted before persistence | P1 |
| US-13 | Network engineer: import OhmZ results so I can maintain exposure inventory | Given a JSON/NDJSON scan fixture, then each ScanRecord (ip, port, protocol, status, service, version, tls, rtt_us, timestamp) creates a timestamped service observation; absent ports are not marked closed without coverage evidence; scripts output is parsed for extended metadata | P1 |
| US-14 | Hunter: replay events so I can tune rules safely | Given a historical selection, then replay produces separate results and sends no live notifications | P1 |
| US-15 | Operator: enable a decoy so I can observe suspicious interaction | Given an isolated test deployment, then interaction creates a redacted event and no command executes | P1 |
| US-16 | Manager: export evidence-backed incident reports so I can communicate risk | Given a resolved incident, then export contains timeline, findings and disposition | P1 |
| US-17 | Administrator: restrict viewer actions so evidence is protected | Given viewer access, then rule changes and incident assignment are denied and logged | P1 |
| US-18 | Operator: remove old events so storage remains controlled | Given expired events and held evidence, then only non-held expired data is deleted | P1 |
| US-19 | Operator: recover from worker failure so event processing continues | Given killed worker, then supervisor restarts it and pending work resumes | P1 |
| US-20 | Operator: add a node so processing capacity can scale | Given durable partition assignment, then events retain per-key ordering and duplicate deliveries are harmless | P2 |
| US-21 | Security engineer: compare assessment runs to detection windows so I measure coverage | Given authorized test manifest and events, then report classifies observed/detected/unobserved/unknown with evidence | P1 |
| US-22 | Maintainer: add an adapter so new sources can be supported | Given adapter behavior and fixtures, then contract tests pass without changing core rules | P1 |

## 7. Architecture

### 7.1 Logical architecture

```mermaid
flowchart TD
  A[Authorized telemetry] --> B[Specter adapters]
  B --> C[Validation and normalization]
  C --> D[Durable event inbox / Graveyard]
  D --> E[Broadway processing]
  E --> F[Phantom rules]
  E --> G[Shadow behavior]
  E --> H[Wraith enrichment]
  F --> I[Nightmare correlation]
  G --> I
  H --> I
  J[OhmZ exports] --> K[Oracle asset inventory]
  L[AnarCry exports] --> K
  K --> I
  I --> M[Eclipse alerts and incidents]
  M --> N[Watchtower CLI / LiveView]
  M --> O[Notification outbox]
  D --> P[Revenant replay]
  Q[Isolated deception services] --> B
```

The diagram is logical, not a prescription for a separate service per module. Begin with a modular monolith. Keep storage, detection and source interfaces explicit to allow later separation.

### 7.2 OTP supervision tree

```text
Haunter.Application (one_for_one)
├── Haunter.Repo
├── Haunter.TelemetrySupervisor
├── Haunter.Registry
├── Haunter.RuleStore
├── Haunter.SourceSupervisor (DynamicSupervisor)
│   └── SourceWorker per configured source
├── Haunter.PipelineSupervisor
│   └── Broadway pipeline / bounded producers
├── Haunter.CorrelationSupervisor
│   └── Partition workers and bounded state
├── Haunter.JobSupervisor
│   └── Oban (when scheduled jobs are introduced)
└── HaunterWeb.Supervisor (when web profile is enabled)
```

Use supervisors for lifecycle and recovery, not as a substitute for durable state. Avoid a global GenServer bottleneck. Partition work by stable entity key where ordering is required. Keep network I/O and expensive parsing outside critical state processes. Define restart intensity limits and expose failures rather than creating infinite crash loops.

### 7.3 Event lifecycle and delivery guarantees

1. Adapter reads a bounded message and validates source identity.
2. Normalize, redact and compute stable idempotency key.
3. Commit event and pending work transactionally to the durable inbox.
4. Acknowledge producer or advance source checkpoint only after commit.
5. Worker claims a bounded batch, evaluates pinned rules and enriches data.
6. Commit alerts, processing status and notification outbox atomically where possible.
7. Correlation workers update state and persist checkpoints; replay can reconstruct state.
8. Failed jobs retry with bounded exponential backoff; permanent failures enter quarantine.
9. Notifications deliver at least once; recipients receive stable idempotency keys.

Delivery is **at least once with idempotent processing**, not a claim of exactly-once distributed delivery. A PostgreSQL inbox with lease-based claims is the initial durable queue; Broadway is the processing abstraction, not durable storage itself. A custom producer or polling bridge must be tested for demand and lease recovery. A crash after commit but before acknowledgement is expected and handled through deduplication.

### 7.4 Technology decisions

| Layer | Initial choice | Later option / rationale |
|---|---|---|
| Runtime | Elixir / OTP | Pin a mutually compatible supported pair in CI before release |
| Architecture | Modular Mix application | Umbrella only if independently deployable boundaries justify it |
| Ingestion | Streaming file reader, supervised adapters | Thousand Island for protocol listeners where appropriate |
| Processing | Broadway / GenStage | Durable PostgreSQL inbox producer; optional broker later |
| Persistence | PostgreSQL + Ecto | ClickHouse for high-volume analytics after measurement |
| Hot state | ETS with bounded state and TTL | Durable snapshots or rebuild for restart |
| Scheduling | Oban from scheduled-job milestone | Do not use it as an unbounded raw-event transport |
| Web | Phoenix LiveView, PubSub | Authenticated server-side events |
| HTTP | Req / Finch | Explicit timeouts and approved destinations |
| Observability | Telemetry, structured logs | OpenTelemetry, Prometheus, Grafana |
| Tests | ExUnit, StreamData | Integration, load, fault and security tests |
| Packaging | Mix release, OCI container | Optional native packages after demand |
| Clustering | Single node initially | libcluster + secured Distributed Erlang later |

### 7.5 Suggested repository layout

```text
haunter/
├── lib/haunter/
│   ├── application.ex
│   ├── cli.ex
│   ├── config/
│   ├── specter/             # source adapters and normalization
│   ├── phantom/             # rule compiler and evaluator
│   ├── shadow/              # behavioral detection
│   ├── wraith/              # indicator enrichment
│   ├── nightmare/          # correlation windows
│   ├── oracle/             # inventory and exposure context
│   ├── graveyard/          # storage, retention, inbox
│   ├── eclipse/            # alerts, incidents, notifications
│   ├── revenant/           # replay
│   ├── poltergeist/        # decoy event contracts
│   ├── mirage/             # deception management
│   └── integrations/
├── lib/haunter_web/         # Watchtower (later milestone)
├── priv/repo/migrations/
├── rules/{builtin,examples}/
├── schemas/
├── test/{unit,integration,fixtures,property,security}/
├── config/
├── deploy/
├── docs/{adr,architecture,operations,integrations}/
├── mix.exs
├── Dockerfile
├── compose.yaml
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
└── LICENSE
```

## 8. Data contracts

### 8.1 Normalized event (illustrative, v1)

```json
{
  "schema_version": 1,
  "event_id": "evt-01-example",
  "source_id": "lab-linux-01",
  "source_event_id": "journal-cursor-example",
  "occurred_at": "2026-11-29T12:00:00Z",
  "ingested_at": "2026-11-29T12:00:01Z",
  "event_type": "authentication.failure",
  "category": "authentication",
  "asset_id": "asset-lab-01",
  "actor": {"id": "synthetic-user"},
  "network": {"source_ip": "192.0.2.10"},
  "outcome": "failure",
  "attributes": {"service": "sshd"},
  "raw_ref": "evidence-example",
  "tags": ["lab", "synthetic"]
}
```

Use UTC timestamps and explicit time precision. Missing required timestamps cause quarantine or a documented fallback flag. Preserve original event provenance. Unknown optional fields are retained only through bounded extensions. Idempotency keys prefer stable producer IDs; file adapters may use source identity, file generation and record offset. Content hash alone must not collapse two legitimate identical events.

### 8.2 Detection rule (illustrative native YAML)

```yaml
schema_version: 1
id: haunter.auth.failure-threshold
version: 1
name: Repeated authentication failures
status: experimental
severity: medium
match:
  all:
    - field: event_type
      op: eq
      value: authentication.failure
aggregate:
  group_by: [asset_id, network.source_ip]
  window_seconds: 300
  count_gte: 5
metadata:
  attack_techniques: [T1110]
  description: Investigate repeated authentication failures.
```

This threshold example depends on the correlation milestone, not v0.1. The v0.1 engine evaluates single-event predicates. Group keys missing from events do not become a shared global bucket. Rule IDs, severity, thresholds, operators and field names must validate against the published schema. Rule evaluation never executes arbitrary code.

### 8.3 Entities and relationships

| Entity | Key fields | Relationship |
|---|---|---|
| Source | id, type, owner, config reference, health | emits events |
| Asset | id, identifiers, owner, criticality, first/last seen | has observations and findings |
| AssetObservation | id, asset_id, source, observed_at, service, evidence | time-bounded observation |
| Finding | id, external_id, source, asset_id, CWE, CVSS, confidence, status | vulnerability context, not detection |
| Event | id, source_id, timestamps, type, asset_id, payload | immutable normalized evidence |
| RuleVersion | rule_id, version, hash, definition, activation time | generates alerts |
| Alert | id, rule version, event refs, severity, confidence, status | belongs to zero or more incident links |
| Incident | id, title, priority, state, assignee, opened_at | groups alerts |
| Indicator | type, value, source, confidence, expires_at | enriches events |
| ReplayRun | id, input manifest, ruleset hash, status | isolated output namespace |
| Suppression | id, scope, reason, author, expires_at | filters notifications / active alerts |
| AuditEntry | actor, action, entity, timestamp, change summary | append-oriented history |
| CoverageRun | id, assessment manifest, window, expected controls | links assessments to defensive evidence |

Indexes: event time/source/type, asset identifiers, alert status/time, unique source idempotency key, rule version, pending inbox lease. Time-partition large event tables when needed. Enforce foreign keys for durable metadata. Raw evidence storage is optional, encrypted, access-controlled and separately retained.

### 8.4 OhmZ import contract (illustrative, based on ScanRecord)

```json
{
  "ip": "192.168.1.10",
  "port": 443,
  "protocol": "tcp",
  "status": "open",
  "service": "https",
  "version": "nginx/1.25.3",
  "extra": "Ubuntu",
  "tls": true,
  "scripts": "http-title: Dashboard | http-robots: 3 disallowed",
  "rtt_us": 1250,
  "timestamp": 1732886400
}
```

OhmZ stores `ip` as `u32` internally and `timestamp` as `i64` (Unix epoch). The `status` field uses nmap-compatible values: `open`, `closed`, `filtered`. The `scripts` field is a pipe-delimited string of script results when `-sC` is active. The `service` and `version` fields are populated only with `-sV` (banner grabbing). JSON output is per-host-grouped via `-oJ`; NDJSON emits one record per line. The adapter must handle both formats. Fields `version`, `extra`, `service` and `scripts` may be null. The `tls` field indicates whether the port was detected as TLS-wrapped. Future IPv6 support will change `ip` from u32 to a tagged union; the adapter should accept both string and numeric IP representations.

### 8.5 AnarCry import contract (illustrative, based on Finding record)

```json
{
  "module": "SSRF",
  "endpoint": "/api/fetch?url=",
  "title": "Server-Side Request Forgery - Internal Network Access",
  "severity": "CRITICAL",
  "evidence": "Response contains ami-id from AWS metadata endpoint",
  "impact": "Internal network access via SSRF allows reading cloud metadata",
  "reproduction": "curl -X GET 'https://target.com/api/fetch?url=http://169.254.169.254/latest/meta-data/ami-id'",
  "recommendation": "Validate and restrict URL schemes and destinations in server-side requests",
  "cweId": "CWE-918",
  "cweTitle": "Server-Side Request Forgery (SSRF)",
  "cvssVector": "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
  "cvssScore": 10.0
}
```

AnarCry findings are deduplicated by `module|endpoint|title`. The `severity` enum is CRITICAL/HIGH/MEDIUM/LOW/INFO. CWE and CVSS are auto-resolved from the knowledge base at finding creation via `Finding.of()`. SARIF v2.1.0 export provides the same data with standard SARIF structure including `tool`, `runs[].results[]`, `ruleId`, `message`, `locations` and `properties` for CWE/CVSS. The adapter should prefer SARIF when available for structured parsing; fall back to native JSON for older exports. Sensitive data (tokens, credentials, reproduction payloads) must be redacted before Haunter persistence per section 9.2.

### 8.6 Risk prioritization proposal

Maintain four distinct values: source CVSS (when available), detection severity, confidence, and operational priority. Initial optional priority index: `100 × (0.45S + 0.25C + 0.20A + 0.10E)` where S is normalized detection severity, C confidence, A asset criticality and E relevant exposure context. All are bounded 0–1. Missing optional factors use documented neutral defaults and an uncertainty flag; absent detection severity or confidence prevents automatic scoring. Thresholds proposed: 0–24 low, 25–49 medium, 50–74 high, 75–100 urgent. This is an experimental triage heuristic, not a CVSS replacement or calibrated probability. Analyst review remains authoritative.

## 9. Integration requirements

### 9.1 OhmZ adapter

- Accept JSON (-oJ) and NDJSON output formats, initially as offline file imports.
- Validate the real schema using maintainer-approved fixtures against the `ScanRecord` struct: `ip`, `port`, `protocol`, `status`, `service`, `version`, `extra`, `tls`, `scripts`, `rtt_us`, `timestamp`.
- Map fields to Haunter asset observations:
  - `ip` (u32 or string when IPv6 arrives) + `port` + `protocol` -> service endpoint identity.
  - `status` (open/closed/filtered) -> observed state. Distinguish all three; never infer closed from absence.
  - `service` + `version` + `extra` -> service metadata (nullable; require `-sV` for population).
  - `tls` (bool) -> transport encryption observation.
  - `scripts` (pipe-delimited string) -> extended detection metadata; parse individual script results.
  - `rtt_us` (microseconds) -> network latency observation.
  - `timestamp` (Unix i64) -> observation time; convert to UTC ISO 8601.
- Handle host-grouped JSON (array of records per host) and flat NDJSON (one record per line).
- Preserve evidence of scan configuration: scan type, rate, timing template, excluded ranges, shard identity if present. These are not in `ScanRecord` today; extract from file metadata or companion files when available.
- Record observation scope and completeness; distinguish unknown, open, closed and filtered. Never interpret absent ports as closed without explicit coverage evidence (OhmZ scans specific port ranges, not all 65535 by default).
- Prepare for IPv6 support: OhmZ Phase 8 will change `ip` from u32 to a tagged union (`IpAddr { v4: u32, v6: u128 }`). The adapter should accept both formats gracefully.
- Support the `-oA` multi-format output: when a directory contains `.json`, `.xml`, `.gnmap` and `.nmap` files with the same prefix, prefer JSON for structured import and reference the others as evidence.
- Do not invoke the scanner automatically in the initial integration.

### 9.2 AnarCry adapter

- Accept native JSON findings export and SARIF v2.1.0 with validated fixtures. Prefer SARIF for structured parsing (standard `tool.driver.rules[]`, `runs[].results[]` with `ruleId`, `locations`, `properties` for CWE/CVSS). Fall back to native JSON for older exports or when SARIF is unavailable.
- Map the 12-field Finding record to Haunter finding model:
  - `module` -> source scanner module (e.g., "SSRF", "JWT", "SQLi"). Use as finding category.
  - `endpoint` -> affected URL/path. Link to asset by host extraction.
  - `title` -> finding title. Preserve for display and deduplication.
  - `severity` (CRITICAL/HIGH/MEDIUM/LOW/INFO) -> source severity. Keep distinct from Haunter alert severity.
  - `evidence` -> raw evidence snippet. Redact tokens, credentials and sensitive headers before persistence.
  - `impact` -> impact description from AnarCry or enriched from KB.
  - `reproduction` -> step-by-step reproduction. Strip or redact actual credentials, JWT tokens and curl commands containing auth headers. Do not retain reproduction payloads by default; store redacted reference only.
  - `recommendation` -> remediation guidance from KB.
  - `cweId` + `cweTitle` -> CWE classification. AnarCry auto-resolves these from its 47-entry knowledge base.
  - `cvssVector` + `cvssScore` -> CVSS v3.1 assessment. Per-finding vectors (not flat module-level). Preserve as source CVSS; do not use as Haunter incident severity directly.
- Respect AnarCry's deduplication key (`module|endpoint|title`); map to Haunter's idempotency key for import dedup.
- Acknowledge that AnarCry findings from ExploitOrchestrator (Phase 3) carry validation status (CONFIRMED, FALSE_POSITIVE, NEEDS_MANUAL, ERROR) and exploit evidence. When present, preserve validation status as metadata.
- Extract knowledge base context when available: KB entries carry VRT IDs (Bugcrowd taxonomy), CWE IDs, notable CVEs, payloads used, escalation techniques and false positive indicators. These enrich Haunter's exposure context but are not detection evidence.
- Preserve source finding identity, scan timestamp (from report filename pattern `anarcry-findings-*.json`), assessment scope (target URL, enabled modules) and tool version (2.5.0 from `build.gradle`).
- Do not trigger offensive scans, validation or exploitation automatically.

### 9.3 Purple Team coverage workflow

Import an authorized exercise manifest containing test ID, approved asset, observation window, expected event sources and expected rule IDs. Join assessment records to defensive telemetry by stable asset identity and bounded time window. Classify each test as detected, observed-but-not-detected, unobserved, or unknown (missing telemetry/ambiguous mapping). Report coverage as detected divided by evaluable tests and separately report unknown count. No claim of prevention or comprehensive ATT&CK coverage from these observations alone.

AnarCry's SARIF v2.1.0 export provides structured `ruleId`, `locations` and CWE/CVSS `properties` per finding, making it suitable as the primary assessment input format. Each SARIF `result` can be mapped to a test case by `ruleId` (scanner module) and `locations[].physicalLocation` (target endpoint). AnarCry's ExploitOrchestrator validation status (CONFIRMED, FALSE_POSITIVE, NEEDS_MANUAL) can further qualify coverage classification. OhmZ scan results provide the infrastructure baseline: which hosts/ports were reachable during the exercise window, adding observability context to coverage gaps.

### 9.4 Adapter interface

Each adapter exposes configuration validation, streaming/read behavior, normalization, checkpoint semantics, health and a versioned compatibility manifest. The core must not rely on adapter-specific field names. Unknown schema versions fail safely and are visible to operators.

## 10. Interfaces and API

### 10.1 CLI (proposed, not executable until implemented)

```bash
haunter init --config ./haunter.yaml
haunter config validate --config ./haunter.yaml
haunter ingest file ./fixtures/auth.ndjson --source lab-linux
haunter events query --source lab-linux --limit 100 --format json
haunter rules validate ./rules/example.yaml
haunter rules test ./rules/example.yaml --events ./fixtures/auth.ndjson
haunter rules activate ./rules/example.yaml
haunter alerts list --severity high --format json
haunter replay create --from 2026-11-29T00:00:00Z --to 2026-11-30T00:00:00Z --ruleset candidate
haunter import ohmz ./fixtures/ohmz.json
haunter import anarcry ./fixtures/anarcry.json
haunter incidents list
haunter report export --format markdown
haunter health
haunter serve
```

Exit codes: 0 success, 1 runtime failure, 2 invalid arguments/configuration, 3 partial import/rejected records, 4 permission denied. JSON output on stdout; diagnostics on stderr. No credentials on command line; use protected secret references.

### 10.2 Proposed HTTP API (from authenticated ingestion / dashboard milestones)

| Method | Route | Purpose |
|---|---|---|
| POST | /api/v1/events | Bounded authenticated batch ingestion |
| GET | /api/v1/events | Paginated event queries |
| GET | /api/v1/alerts | Filter alerts |
| GET | /api/v1/alerts/:id | Evidence detail |
| GET | /api/v1/incidents | Incident listing |
| PATCH | /api/v1/incidents/:id | Authorized state/assignment transition |
| POST | /api/v1/rules/validate | Validate candidate rule |
| POST | /api/v1/replays | Create isolated replay |
| GET | /api/v1/replays/:id | Replay status |
| POST | /api/v1/imports | Register bounded offline import |
| GET | /health/live | Minimal liveness |
| GET | /health/ready | Dependency readiness, no sensitive details |

Use explicit versioning, cursor pagination, bounded query ranges, stable error codes, per-source credentials and request limits. Return 429/503 for overload as appropriate. Authorization is enforced on every request and object. Asynchronous imports return a job identifier only after durable registration.

### 10.3 Watchtower information architecture

Dashboard (health, event rates, alerts), Events (filters and evidence), Alerts (triage), Incidents (timeline, assignments), Assets (inventory and findings), Rules (versioning and test results), Intelligence (IOC feeds), Replay (historical runs), Deception (status only by default), Settings (roles, retention and source configuration).

Brand direction: original spectral mascot with Elixir-drop geometry; high-contrast engraving inspired by AnarCry's visual language (AnarCry uses `logoAnarChy.png` for packaging, FlatLaf dark/light themes). Purple palette: #08060D, #1A1025, #4B2075, #8246AF, #BC8CE0, #F5F5F5. Use original artwork rather than official Pokemon artwork in distributed branding; review name and trademark suitability before public release.

## 11. Security, privacy and threat model

| Threat | Control | Verification |
|---|---|---|
| Forged or replayed source events | Scoped source credentials, TLS, stable IDs, provenance | Auth and replay tests |
| Malicious log payloads / stored XSS | Input limits, output escaping, safe parsing | Security fixtures and browser tests |
| Resource exhaustion | Bounded queues, batch limits, timeouts, quotas, state TTL | Load and overload tests |
| Rule evaluation abuse | Declarative grammar, no eval, regex limits | Fuzz/property tests |
| Secret leakage | Redaction before persistence, no secrets in logs, protected storage | Seeded-secret regression tests |
| Unauthorized investigation access | Least privilege, RBAC, object-level checks, audit | Negative permission tests |
| SSRF from feed or webhook URLs | Approved endpoints, redirect/IP checks, egress policies | Restricted destination tests |
| Compromised decoy | Separate runtime, no privileges, default-deny egress | Isolation and resource tests |
| Cluster impersonation | Private network, TLS distribution, protected node credentials | Deployment security review |
| Supply-chain compromise | Pinned dependencies, CI scanning, signed artifacts where available | Release pipeline checks |
| Evidence tampering | Immutable event semantics, audit history, backup checks | Integrity/restore tests |

Roles: administrator (configuration and lifecycle), analyst (investigations and approved rule actions), viewer (read-only redacted evidence), producer (ingest only). In v0.1 local filesystem/database permissions are the security boundary; no unauthenticated remote interface is enabled. Web authentication must ship before remote dashboard use.

Data minimization: collect only authorized telemetry; default redaction of secrets, cookies, authorization headers and sensitive request bodies; configurable retention (proposal: 30 days events, 90 days alerts, 7 days optional raw evidence); investigation holds require documented authority. Retention and legal obligations depend on deployment jurisdiction and must be reviewed by operators. Do not collect full credentials in honeypots. No default outbound telemetry. Audit administrator actions and sensitive evidence access.

## 12. Non-functional requirements

All performance numbers are proposed release targets, not measured results. Reference benchmark: dedicated Linux host with 8 logical CPUs, 16 GiB RAM, local SSD and PostgreSQL; synthetic 1 KiB average normalized events; 100 simple rules; local database; no external enrichment. Record hardware, rule set, data distribution, database configuration and commit in each benchmark report.

| ID | Metric | Proposed acceptance target |
|---|---|---|
| NFR-01 | v0.1 sustained ingestion + detection | >= 1,000 events/s for 30 min under reference profile |
| NFR-02 | Detection latency | p95 <= 2 s from durable acceptance for single-event rules at target load |
| NFR-03 | Memory | <= 2 GiB Haunter BEAM RSS at reference steady load; database measured separately |
| NFR-04 | Overload | Bounded queues; no acknowledged event loss in tested restart cases |
| NFR-05 | Recovery | Worker restart and backlog resumption within 60 s in fault test |
| NFR-06 | Deduplication | Zero duplicate alerts in deterministic duplicate-delivery fixture |
| NFR-07 | Replay determinism | Identical semantic results for pinned deterministic rules and input |
| NFR-08 | Availability | v1 target 99.9% for agreed deployment profile, not promised in MVP |
| NFR-09 | Query latency | p95 <= 2 s for indexed 24h filters on benchmark dataset; report dataset size |
| NFR-10 | Backup recovery | Initial operational objective RPO <= 24h, RTO <= 4h in tested single-node deployment |
| NFR-11 | Distributed scale | v1 benchmark 1/2/3 nodes; document throughput gain and bottlenecks rather than promise linear scale |
| NFR-12 | Observability | Counters, rates, queue depth, processing lag, error classes, restart counts, rule matches and notification failures |

At 1,000 events/s and 1 KiB/event, raw payload volume is approximately 88 GB/day before indexes, WAL, replicas or compression. The throughput test is not a recommendation to retain that load for 30 days on the reference host. Measure actual storage amplification and size retention accordingly.

## 13. Deployment and operations

Local profile: one Mix release or container plus PostgreSQL, persistent volumes, non-root user, loopback-only management, optional local CLI. Developer Compose profile uses synthetic fixtures and no external feeds. Production profile adds TLS termination, source authentication, secret injection, backups, restricted network policies and monitoring. Decoys are separate services on an isolated network.

Configuration groups: storage, source definitions, processing concurrency, batch/message limits, rule directories, retention, correlation windows, notifications, redaction, web auth and telemetry. Environment-specific secrets are references, not committed values. Invalid configuration fails startup with redacted diagnostics.

Operational runbooks: backlog saturation, database unavailable, corrupted input, rule rollback, disk pressure, expired credentials, failed notification, backup restore, node loss, decoy isolation incident. On disk pressure, reject new ingestion before acknowledgement and preserve committed evidence; never silently delete active evidence to make room.

Distributed design: durable work leases and fencing tokens, explicit partition ownership, lease expiration/recovery, idempotent commits and per-entity ordering. Node discovery is not consensus. PostgreSQL initially coordinates durable state; HA database or broker requires separate architecture and failure testing. Simulate network partition, node crash and rebalancing before claiming HA.

## 14. Testing and quality strategy

| Level | Required coverage |
|---|---|
| Unit | Normalizers, schema validators, predicates, scoring and state transitions |
| Property | Malformed events, random input, ID dedup, time window boundaries |
| Contract | OhmZ/AnarCry versioned fixtures; adapter behaviors; API schema |
| Integration | PostgreSQL transaction/lease recovery, inbox/outbox, replay and checkpoint |
| End-to-end | Import -> detect -> inspect -> acknowledge -> export |
| Security | RBAC, secret redaction, safe parsing, SSRF controls, decoy isolation |
| Performance | Sustained traffic, bursts, slow consumers, high-cardinality inputs |
| Fault injection | Kill workers, restart service, database outage, repeated delivery |
| Compatibility | Supported Elixir/OTP matrix and Linux architectures chosen before release |

Use synthetic or explicitly approved sanitized fixtures. No dependency on live external scan targets in default CI. Minimum proposed coverage: 80% line coverage in core packages, with explicit branch/edge tests for authorization, idempotency and parsing; percentage is not a substitute for critical-path coverage.

CI gates: formatting (`mix format --check-formatted`), compilation with warnings treated as errors, ExUnit, static analysis (Credo/Dialyzer as configured), dependency/security review, container scanning, contract tests and release smoke test. Benchmarks run on a controlled environment, not every noisy shared runner. Document known limitations in each release.

## 15. Implementation roadmap and sprint backlog

Estimates below are solo-maintainer planning ranges in focused engineering weeks, not delivery promises. Independent tasks may overlap; calendar duration depends on availability and actual complexity.

| Release | Epic | Estimate | Dependencies | Exit gate |
|---|---|---|---|---|
| v0.1.0 Genesis | Core, local JSON pipeline, rules, replay | 3–5 weeks | schema and storage ADR | local end-to-end and restart tests |
| v0.2.0 Specter | Linux sources, authenticated ingestion, health | 2–4 weeks | durable inbox | source contracts and overload tests |
| v0.3.0 Phantom | rule lifecycle, Sigma subset, ATT&CK references | 3–5 weeks | native evaluator | compatibility matrix and fixture suite |
| v0.4.0 Nightmare | windowed correlation, incidents, IOC enrichment | 4–6 weeks | event time, rule versions | sequence/restart/dedup tests |
| v0.5.0 Poltergeist | isolated decoys, canaries | 2–4 weeks | ingestion and alerting | isolation review and synthetic test |
| v0.6.0 Watchtower | LiveView, RBAC, investigations | 4–6 weeks | incident model | role tests and UI workflow |
| v0.7.0 Convergence | scanner adapters and coverage reports | 2–4 weeks | real export fixtures, asset model | adapter and coverage contract tests |
| v1.0.0 Haunting | distributed workers, hardening, release | 4–8 weeks | durable leases, observability | fault tests, benchmarks, restore drill |

### 15.1 Genesis task breakdown

| Task | Description | Depends on | Done when |
|---|---|---|---|
| GEN-01 | Initialize Mix repo, formatter, CI, license decision | — | CI runs clean skeleton |
| GEN-02 | ADRs for event envelope, storage and processing | GEN-01 | decisions and alternatives recorded |
| GEN-03 | Ecto migrations for events, inbox, rules, alerts | GEN-02 | migration and rollback smoke tests |
| GEN-04 | Streaming NDJSON adapter and redaction | GEN-02 | valid/malformed/oversize fixtures pass |
| GEN-05 | Idempotent durable acceptance and checkpoints | GEN-03/04 | crash/retry fixtures pass |
| GEN-06 | Native rule parser/compiler and single-event evaluator | GEN-02 | positive/negative tests pass |
| GEN-07 | Bounded processing pipeline and alert transaction | GEN-05/06 | slow consumer and restart tests pass |
| GEN-08 | CLI init, ingest, query, rule test, alert list | GEN-05/06/07 | CLI smoke script passes |
| GEN-09 | Isolated replay with pinned rule hashes | GEN-07 | deterministic replay test passes |
| GEN-10 | Metrics, documentation, Docker/Compose | GEN-07 | fresh deployment reproducible |
| GEN-11 | Security review and benchmark baseline | GEN-08/09/10 | release gate checklist signed off |

### 15.2 Later release work packages

- **Specter:** source registry, journald export adapter, syslog parser, HTTP batch endpoint, per-source auth, quotas, checkpoint documentation, dashboards for lag metrics.
- **Phantom:** rule schema/version store, activation/rollback, fixture CLI, supported Sigma translator, suppression expiry, ATT&CK metadata registry, contribution guidelines.
- **Nightmare:** event-time windows, thresholds and sequences, partition state, persisted checkpoints, local IOC list ingestion, incident grouping, notification outbox, risk explanation.
- **Poltergeist:** isolation deployment, HTTP decoy, canary lifecycle, redacted events, egress verification, operational teardown documentation.
- **Watchtower:** login/session handling, RBAC, event explorer, alert triage, incident timeline, rule/replay workflow, accessibility and negative authorization tests.
- **Convergence:** real scanner fixtures (OhmZ JSON/NDJSON with ScanRecord fields, AnarCry SARIF v2.1.0 and native JSON with 12-field Finding records), versioned adapters with schema validation, asset reconciliation by host/IP identity, finding context enrichment from AnarCry KB (47 entries, CWE/CVSS/VRT), approved exercise manifest, SARIF-based coverage reports with ExploitOrchestrator validation status.
- **Haunting:** partition lease coordination, secure node membership, failure tests, performance profiling, retention/restore, operational documentation and signed release artifacts where feasible.

## 16. Alternative implementation approaches

| Approach | Advantages | Trade-offs | Decision |
|---|---|---|---|
| A: PostgreSQL-first modular monolith | Few dependencies, atomic transactions, easier replay and local deployment | Database can become ingestion bottleneck | Recommended MVP |
| B: Broker-first event platform (e.g. Kafka-compatible) | Durable partitioned streams, independent consumers | More operational complexity, schema coordination, duplicate handling | Revisit when benchmark/load demands it |
| C: Embedded local-only CLI storage | Very simple distribution and lab use | More migration work for concurrent remote ingestion and clustering | Optional future lightweight profile |

PostgreSQL-first is an architectural choice made for this PRD, not a user-confirmed constraint. Revisit after GEN-11 if sustained throughput or retention economics fail the target. ClickHouse may be introduced for analytical storage while PostgreSQL retains transactional metadata and processing coordination. Avoid premature microservices and dual writes until the consistency model is specified.

## 17. Product metrics and release gates

Product success metrics: time to first valid detection (target <= 15 min on documented lab setup), percentage of valid fixture events accepted (100%), detection fixture precision/recall on labeled synthetic corpus (report per rule, no production claims), median triage time (measure before setting improvement target), false-positive feedback rate, unknown coverage fraction, replay reproducibility and deployment recovery time.

MVP gate: clean installation; JSON fixture ingestion; deterministic rule detection with evidence; duplicate safety; restart recovery; bounded overload; isolated replay; redaction checks; basic metrics; documented limits; benchmark report. No dashboard, clustering or honeypot required for Genesis.

Definition of done for every story: implementation reviewed, automated acceptance test, failure-path test, security implications considered, documentation updated, no unresolved critical defect, migration/backward compatibility addressed where relevant, and owner approval.

v1 gate: all selected P0/P1 requirements completed or explicitly deferred; authenticated dashboard; verified scanner adapters; incident and correlation workflows; isolated deception; tested distributed failure recovery; backup/restore drill; published benchmark methodology and limitations; vulnerability disclosure policy aligned with the release.

## 18. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Scope creep into full SIEM/EDR | High | Strict Genesis gate and modular roadmap |
| Unbounded actor/cardinality state | High | TTL, quotas, metrics and property tests |
| False positives and overconfident correlation | High | Evidence-first rules, confidence and analyst disposition |
| Storage amplification | High | Retention sizing, partitioning, benchmark-driven analytics store |
| Scanner export schema drift | Medium | Versioned contracts and real fixtures. OhmZ Phase 8 will change ip from u32 to tagged union for IPv6; AnarCry evolves rapidly (v1.1 to v2.5.0 in active development with new modules per release). Pin adapter versions to tested scanner releases |
| Duplicate processing after failure | High | Stable IDs, unique constraints and transactional outbox |
| Insecure decoy deployment | High | Isolation, default-deny egress and separate release gate |
| Distributed split brain / lease races | High | Durable ownership and fencing, failure tests |
| Sensitive telemetry exposure | High | Redaction, scoped access, retention and audit |
| Unsupported standards claimed as complete | Medium | Explicit compatibility matrix and versioned test corpus |
| Branding conflict | Medium | Original artwork and pre-release name/license review |
| Solo maintainer capacity | High | Incremental releases and deferred integrations |

## 19. Open decisions and assumptions

1. Confirm product name **Haunter**, trademark review and original branding.
2. Confirm AGPL-3.0 and dependency/rule licensing policy.
3. Select supported Elixir/OTP version pair and minimum PostgreSQL version; pin after compatibility checks.
4. Obtain real sanitized OhmZ and AnarCry export fixtures and validate against documented schemas. OhmZ `ScanRecord` fields and AnarCry `Finding` record fields are now verified from source code (see sections 8.4-8.5). Remaining work: generate representative fixtures covering edge cases (null optional fields, IPv6 when OhmZ Phase 8 ships, SARIF vs native JSON for AnarCry, ExploitOrchestrator validation metadata).
5. Confirm Linux-first deployment and single-organization trust model.
6. Validate proposed throughput targets, storage budget and retention against real workloads.
7. Decide whether raw evidence storage is needed for particular sources.
8. Select exact Sigma subset and ATT&CK dataset version; verify usage/licensing requirements.
9. Decide when external broker, ClickHouse and distributed clustering become justified by evidence.
10. Review SECURITY.md version policy when introducing Haunter; both sibling projects have stale supported-version tables (OhmZ SECURITY.md lists "0.1.x" but current release is 0.7.x; AnarCry SECURITY.md lists "1.x" but current release is 2.5.0). Coordinate version policy updates across the ecosystem before Haunter's first release. Contact for both: security@effront.gg.
11. Confirm whether optional AI-assisted summaries belong in a later release; never required for detections and never send evidence externally by default.

## 20. Reference materials and documentation plan

Project inputs verified from source repositories:
- **OhmZ** (v0.7.x, Zig 0.14.1): `README.md`, `SECURITY.md`, `PHASE8_ROADMAP.md`, `prd_ohmz.md`, `src/output.zig` (ScanRecord struct), `src/banner.zig` (16+ protocol probes), `src/cli.zig` (flags), `build.zig`. Phases 1-7 implemented (SYN/Connect/FIN/XMAS/NULL/ACK/Window/UDP scans, banner grabbing, OS fingerprinting, script scanning, traceroute, macOS support, 45 signatures). Phase 8 planned (IPv6, SCTP, io_uring, evasion, plugins).
- **AnarCry** (v2.5.0, Java 27, Gradle 9.x): `README.md`, `SECURITY.md`, `build.gradle` (dependency tree, 47-entry KB generation task), `docs/PRD-master.md`, `src/main/java/gg/effront/anarcry/scanner/` (44 modules), `src/main/java/gg/effront/anarcry/model/Finding.java` (12-field record). Full changelog from v1.1 through v2.5.0 reviewed.
- Existing project references: [OhmZ](https://github.com/effront/OhmZ), [AnarCry](https://github.com/effront/anarcry), [Effront](https://github.com/effront).

Source code analysis confirms the ecosystem boundaries and provides verified field-level schemas for adapter implementation. Runtime performance claims (OhmZ throughput, AnarCry scan timing) remain unverified pending independent benchmarks.

Technical documentation to consult during implementation (links are reference starting points, not a claim of current version compatibility): [Elixir](https://elixir-lang.org/), [Erlang/OTP](https://www.erlang.org/), [Broadway](https://hexdocs.pm/broadway/), [Phoenix](https://www.phoenixframework.org/), [Ecto](https://hexdocs.pm/ecto/), [Oban](https://hexdocs.pm/oban/), [Sigma](https://sigmahq.io/), [MITRE ATT&CK](https://attack.mitre.org/), [OASIS CTI](https://oasis-open.github.io/cti-documentation/).

Required deliverables: README with quickstart and actual feature status; architecture overview and ADRs; event/rule JSON schemas; adapter specification; threat model; operator guide; benchmark reports; rule authoring guide; SECURITY.md; CONTRIBUTING.md; changelog; license and third-party notices.

---

**HAUNTER — Nothing hides forever.**  
*Built for defenders. Powered by effront.*
