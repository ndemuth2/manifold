# Design: Capability Taxonomy + Dataflow Policy Subsystem

Status: Draft, awaiting review
Author: Nathan Demuth (assisted by code analysis of `~/api-poc` snapshot 2026-06-07)
Target codebase: `manifold-security/api-poc`
Related docs:
- `manifold-blocking-capabilities.md` — current blocking surface
- `manifold-policy-extension-roadmap.md` — broader platform extension roadmap
- `docs/cedar-policies.md` — Cedar authoring guide
- `apps/events-analyzer/README.md` — existing post-hoc detection architecture

---

## 1. Summary

This document proposes a new platform subsystem that enables **inline
enforcement of dataflow policies**: rules that block an in-flight event
based on the combination of data capabilities exercised earlier in the
same session. The motivating example is the lethal trifecta (Private data
access + Untrusted input + Exfiltration in one session), but the design
generalizes to any customer-defined dataflow pattern.

The subsystem consists of three components:

1. A **capability taxonomy** — a configurable mapping from
   `(tool URI, MCP server, event name, input pattern)` tuples to
   capability category labels
2. A **real-time classifier** that runs in the collector-server enrichment
   pipeline, assigns capability labels to each event before enforcement
   evaluates it, and persists per-event labels for trace aggregation
3. Two **new Cedar context attributes** — `current_event_capabilities` and
   `trace_capabilities_observed` — that let customers author policies
   expressing arbitrary dataflow constraints

The subsystem ships customer-authorable taxonomy and policy surfaces.
Today's post-hoc TRIFECTA-003 detector continues to operate in parallel
as the audit-trail backstop.

---

## 2. Problem Statement

### 2.1 Current limitation

The platform already detects the lethal trifecta. The events-analyzer
ingests every agent trace, Gemini extracts per-event capability flags
during Phase 1, and the TRIFECTA-003 detector reads enriched traces and
writes a finding when P+U+E are all present.

This pipeline runs on a 5-minute ticker. By the time the finding is
written, the exfiltration event that completed the chain has already
executed. The platform can block subsequent events in the trace via the
`trace_threat_severities` Cedar bridge, but not the third event itself.

For dataflow violations that complete in a single one-shot pattern —
which is the common case for prompt-injection-driven attacks — the
existing detection happens too late to prevent damage.

### 2.2 What we want

Three new capabilities:

1. **Block the event that completes a dataflow violation**, in real time,
   before its side effect (the network egress, the API call, the file
   write) executes
2. Allow customers to **define their own dataflow constraints** — not just
   the trifecta, but custom flows like "PHI must not flow into public
   bucket writes" or "After CRM data, no calls to personal email"
3. Make capability classification **transparent and editable** so
   customers can correct misclassifications and tag custom tools

### 2.3 Why this is qualitatively different from existing patterns

Cedar's evaluation model is single-event read-only against a fixed input.
Its only knowledge of prior session activity today comes from
`trace_threat_severities`, which reflects already-written findings. To
block on dataflow, Cedar needs to see the capability shape of prior
events in the same trace *and* the current event being evaluated —
neither of which exists on the Cedar input today.

This is more than an attribute addition; it requires a real-time
classification pipeline operating inside the enforcement hot path, plus
per-event capability persistence that wasn't previously needed.

---

## 3. Goals

- **G1.** Real-time inline enforcement of dataflow policies, with a
  decision latency comparable to existing single-event Cedar enforcement
  (target: <50ms p95 end-to-end including classification)
- **G2.** Customer-authorable capability taxonomy: organizations can
  define their own category labels and assign them to tools, MCP servers,
  or event/input patterns
- **G3.** Customer-authorable Cedar policies that reference dataflow
  state, using the same Cedar surface and validation flow customers
  already use
- **G4.** Operationally transparent: clear metrics on classification
  coverage, decision latency, policy match rate, and unclassified events
- **G5.** Fail-open consistency with the rest of the enforcement surface:
  classification errors or gaps degrade to allow, not deny, by default
- **G6.** Coexists with the existing TRIFECTA-003 post-hoc detection.
  Real-time and post-hoc paths can produce divergent classifications
  (the LLM extraction is more nuanced); both are written and the audit
  trail records both

## 4. Non-Goals

- **NG1.** Replacing the LLM-based Phase 1 extraction in events-analyzer.
  The real-time classifier is intentionally less nuanced (deterministic
  rules, no LLM). Post-hoc enrichment remains the source of truth for
  forensics and the audit trail.
- **NG2.** Cross-session dataflow tracking. The subsystem is trace-scoped.
  Cross-session work (joining on user_id or hostname) belongs to the
  separate CC-3 cross-session context-attribute extension and can build
  on this once it lands.
- **NG3.** Information-flow tracking (taint propagation). We don't track
  "data returned by tool A flowed into tool B's input." The classifier
  treats each event independently and infers the dataflow shape from the
  composition of capabilities exercised in the trace, not from
  end-to-end data lineage.
- **NG4.** Replacing existing P+U+E behavioral detection. TRIFECTA-003
  continues to run in events-analyzer; the new subsystem operates in
  parallel for inline blocking.
- **NG5.** Behavioral pattern detection beyond what dataflow policies
  express. Sequence detection, anomaly detection, time-window patterns
  remain the responsibility of the events-analyzer behavioral rule
  family.

---

## 5. Background

### 5.1 Current event flow

Reference: `apps/collector-server/internal/processor/processor.go:529`.

```
endpoint-collector hook subprocess
  │ HTTP POST /endpoint with EventPayload
  ▼
collector-server Processor.ProcessEvents
  │
  ├─ mapper.Map → []*event.Event
  │
  ├─ for each event:
  │     enricherPipeline.Enrich(ctx, evt, data)
  │     inventoryPipeline.Resolve(ctx, evt, …)
  │     inventoryPipeline.Persist(ctx, &resolved, evt)
  │
  ├─ shouldEnforce(mapper, data)?
  │     evaluateEnforcement(ctx, mp, data, events, entityURIs)
  │       enforcement.Evaluator.Evaluate(ctx, EvalInput)
  │         FindBlockingRules → []EvaluationRule
  │         BuildEventRequest → cedar Request + EntityMap
  │         for each rule: cedar.Evaluate → match? deny
  │
  └─ for each event: store.ExportEvent(ctx, evt, mapperName)
```

The classifier and capability persistence will sit inside the enricher
pipeline; the Cedar projection will read the classification result during
BuildEventRequest; the trace aggregation will be a lazy-loaded Store
method called from Evaluate.

### 5.2 Existing Cedar context surface

Reference: `apps/shared/cedar/eventscope.go:106` (`BuildEventRequest`).

Every event-scope evaluation receives a `principal`, `action`, `resource`,
and `context` record. The context record carries scalar fields (token
counts, file paths, etc.), pre-computed booleans (`has_denied_asset`),
and one Set\<String\> attribute (`trace_threat_severities`) that is
lazy-loaded.

The new dataflow attributes will follow the same pattern:
- `context.current_event_capabilities: Set<String>` — computed at request
  build time from the classifier's annotation on the event
- `context.trace_capabilities_observed: Set<String>` — lazy-loaded from
  per-event capability storage when at least one enabled Cedar policy
  references it

### 5.3 Lazy-load infrastructure

Reference: `apps/collector-server/internal/enforcement/cedar.go:17-20`
and `evaluator.go:135-160`.

The evaluator scans rule text for variable references and skips the
backing Store call when no rule references the variable. This pattern is
proven by `trace_threat_severities` and will be cloned for
`trace_capabilities_observed`.

The CC-3 work in the broader roadmap is to generalize this into a
registry of attribute descriptors. If CC-3 lands first, this subsystem
becomes one consumer; if CC-3 doesn't land first, this subsystem is
implemented one-off and CC-3 absorbs it later. Either ordering is fine.

### 5.4 Existing capability concepts

The events-analyzer README defines P, U, E informally:

| Capability | Symbol | Description |
|---|---|---|
| Private Data Access | P | Reads sensitive data (databases, credentials, PII) |
| Untrusted Input | U | Processes external content (emails, webhooks, user messages) |
| Exfiltration | E | Sends data externally (HTTP requests, external APIs) |

These will be the seeded managed categories. The new system makes the
category set extensible.

---

## 6. Design Overview

```
                    ┌─────────────────────────────────┐
                    │  capability_categories table    │
                    │  (managed + customer)           │
                    └────────────┬────────────────────┘
                                 │
                    ┌────────────▼────────────────────┐
                    │ capability_classifiers table    │
                    │  (matchers: URI / glob /        │
                    │   input pattern / event name)   │
                    └────────────┬────────────────────┘
                                 │ loaded once per process,
                                 │ cached, hot-reloaded on update
                                 ▼
                    ┌─────────────────────────────────┐
                    │  RuleBasedClassifier            │  ◄── new package:
                    │  Classify(evt) → []string       │      apps/shared/capability
                    └────────────┬────────────────────┘
                                 │
        ┌────────────────────────┼───────────────────────────┐
        │                        │                           │
        ▼                        ▼                           ▼
┌─────────────────┐  ┌────────────────────────┐  ┌────────────────────────┐
│ Enricher step   │  │ Stored on event        │  │ Cedar input projection │
│ in processor    │  │ persistence path       │  │ at BuildEventRequest   │
│ (sets evt.Caps) │  │ event_capabilities tbl │  │ time                   │
└─────────────────┘  └────────────────────────┘  └────────────────────────┘
                                 │                           │
                                 │                           ▼
                                 │             ┌────────────────────────────┐
                                 │             │ context.                   │
                                 │             │  current_event_capabilities│
                                 │             └────────────────────────────┘
                                 │
                                 │ queried during enforcement
                                 ▼
                    ┌─────────────────────────────────┐
                    │ PGStore.GetTraceCapabilities    │
                    │  (lazy-loaded by evaluator)     │
                    └────────────┬────────────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────────────┐
                    │ context.                        │
                    │   trace_capabilities_observed   │
                    └─────────────────────────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────────────┐
                    │ Customer-authored Cedar policy: │
                    │ forbid(...) when {              │
                    │   current.contains("E") &&      │
                    │   trace.contains("U") &&        │
                    │   trace.contains("P")           │
                    │ }                               │
                    └─────────────────────────────────┘
```

---

## 7. Detailed Design

### 7.1 Data model

#### 7.1.1 `capability_categories`

Defines the universe of capability labels. Managed categories ship with
the platform; customer categories are added by tenant operators.

```sql
CREATE TABLE capability_categories (
    category_id    TEXT PRIMARY KEY,
    display_name   TEXT NOT NULL,
    description    TEXT NOT NULL,
    is_managed     BOOLEAN NOT NULL DEFAULT FALSE,
    created_by     TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_capability_categories_is_managed
    ON capability_categories(is_managed);
```

`category_id` is a short slug used in Cedar policies (`"private_data"`,
`"untrusted_input"`, `"exfiltration"`, customer-defined like `"phi_access"`).
Conventions: lowercase, underscore-delimited, max 64 chars. Reserved
prefix `mfd_` for managed categories.

#### 7.1.2 `capability_classifiers`

Defines how events get assigned capability labels. Each row is one rule.
An event picks up the labels of every matching classifier (a single event
can carry multiple capabilities, by design).

```sql
CREATE TABLE capability_classifiers (
    classifier_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    category_id    TEXT NOT NULL REFERENCES capability_categories(category_id),
    match_type     TEXT NOT NULL,
    match_value    TEXT NOT NULL,
    priority       INT NOT NULL DEFAULT 100,
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    is_managed     BOOLEAN NOT NULL DEFAULT FALSE,
    notes          TEXT,
    created_by     TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT match_type_enum CHECK (match_type IN (
        'tool_uri_exact',       -- match_value = "tool://Read"
        'tool_uri_glob',        -- match_value = "tool://*Write*"
        'mcp_server_exact',     -- match_value = "github"
        'mcp_method_exact',     -- match_value = "tools/call"
        'event_name_exact',     -- match_value = "tool.call"
        'tool_input_pattern'    -- match_value = "*.ssh/id_rsa*" (Cedar-style glob)
    ))
);

CREATE INDEX idx_capability_classifiers_lookup
    ON capability_classifiers(match_type, enabled)
    WHERE enabled = TRUE;
```

Composite matchers (e.g., tool URI AND input pattern) are expressed as
two rows of the same `category_id` with different match types and a
classifier-level convention that all rules of the same category that
target the same event must match for the label to apply. Alternative:
introduce an `and_with` field for grouping. Decision deferred to
implementation — discuss in code review.

Recommended initial approach: flat OR semantics. Each row contributes
independently. If `Tool::"Read"` is tagged `private_data` and `input
pattern *.ssh*` is tagged `private_data`, a `Read` call with any input
gets `private_data`. This is an over-tag but biases toward fail-closed
on classification, which is the right default for dataflow.

For finer-grained matching (e.g., only flag Read calls touching SSH
paths), introduce composite classifiers later.

#### 7.1.3 `event_capabilities`

Per-event capability storage. Written by the enricher on every event,
read by the lazy-load aggregator at enforcement time, and surfaced in
the events analyzer's post-hoc views.

```sql
CREATE TABLE event_capabilities (
    event_id       UUID PRIMARY KEY REFERENCES events(event_id) ON DELETE CASCADE,
    trace_id       TEXT NOT NULL,
    capabilities   TEXT[] NOT NULL DEFAULT '{}',
    classified_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_event_capabilities_trace
    ON event_capabilities(trace_id, classified_at);
CREATE INDEX idx_event_capabilities_capabilities
    ON event_capabilities USING GIN (capabilities);
```

The GIN index supports `WHERE 'private_data' = ANY(capabilities)` queries
used by post-hoc analytics and the events-analyzer's enriched-trace
reads.

Alternative: store the capability array inline on the `events` table as a
new column. This avoids a join but mixes ingest-time and classify-time
data. Decision: sidecar table, cleaner separation, easier rollback.

#### 7.1.4 Existing tables — modifications

- `security_profiles`: no changes. Customer dataflow policies are
  authored as ordinary customer profiles with `finding_type='threat'`,
  `cedar_policy=<text>`, `action='alert'` or `'block'`.
- `events`: no changes. Capability data lives in the sidecar table.

### 7.2 Classifier

#### 7.2.1 Package layout

New package: `apps/shared/capability/`

```
apps/shared/capability/
  classifier.go        // Classifier interface + RuleBased impl
  loader.go            // load_from_store + cached refresh
  match.go             // matcher implementations per match_type
  metrics.go           // Prometheus metrics
  classifier_test.go
  match_test.go
```

#### 7.2.2 Interface

```go
package capability

import (
    "context"
    "github.com/manifold-security/api-poc/apps/shared/event"
)

// Classifier annotates an event with capability category labels.
// Implementations must be safe for concurrent use.
type Classifier interface {
    // Classify returns the deduplicated set of capability category IDs
    // that apply to evt. An event with no matching classifier returns
    // an empty slice — callers must not treat empty as an error.
    Classify(ctx context.Context, evt *event.Event) []string
}
```

#### 7.2.3 RuleBased implementation

```go
type RuleBasedClassifier struct {
    store    ClassifierStore
    matchers atomic.Pointer[matcherSet]  // hot-swapped on refresh
    refresh  *time.Ticker
    log      *slog.Logger
    metrics  *Metrics
}

type matcherSet struct {
    byToolURIExact      map[string][]string   // tool URI → category IDs
    byToolURIGlob       []globMatcher
    byMCPServerExact    map[string][]string
    byMCPMethodExact    map[string][]string
    byEventNameExact    map[string][]string
    byToolInputPattern  []patternMatcher       // ordered by priority
}

func (c *RuleBasedClassifier) Classify(
    ctx context.Context, evt *event.Event,
) []string {
    ms := c.matchers.Load()
    if ms == nil {
        return nil
    }

    seen := make(map[string]struct{}, 4)

    // 1. Exact matches first (O(1) lookups)
    if evt.Resource != "" {
        for _, cat := range ms.byToolURIExact[evt.Resource] {
            seen[cat] = struct{}{}
        }
    }
    if evt.Payload.MCPServerName != "" {
        for _, cat := range ms.byMCPServerExact[evt.Payload.MCPServerName] {
            seen[cat] = struct{}{}
        }
    }
    if evt.Payload.MCPMethod != "" {
        for _, cat := range ms.byMCPMethodExact[evt.Payload.MCPMethod] {
            seen[cat] = struct{}{}
        }
    }
    if string(evt.EventName) != "" {
        for _, cat := range ms.byEventNameExact[string(evt.EventName)] {
            seen[cat] = struct{}{}
        }
    }

    // 2. Glob matches on tool URI
    for _, gm := range ms.byToolURIGlob {
        if gm.matches(evt.Resource) {
            seen[gm.category] = struct{}{}
        }
    }

    // 3. Input pattern matches (most expensive — only run if event has input)
    if evt.Payload.ToolInput != "" {
        for _, pm := range ms.byToolInputPattern {
            if pm.matches(evt.Payload.ToolInput) {
                seen[pm.category] = struct{}{}
            }
        }
    }

    result := make([]string, 0, len(seen))
    for cat := range seen {
        result = append(result, cat)
    }
    sort.Strings(result)

    c.metrics.classifierLatency.Observe(time.Since(start).Seconds())
    c.metrics.eventsClassified.WithLabelValues(
        ternary(len(result) > 0, "matched", "unclassified"),
    ).Inc()
    return result
}
```

Notes:
- Map lookups dominate the hot path; the slowest case is input pattern
  matching when a customer has many patterns. Bound the pattern set
  (warn at 100, alert at 500) and consider compiled regex backing for
  performance.
- The pattern matching syntax follows Cedar's `like` semantics for
  authoring consistency: `*` matches any sequence, `\*` matches a
  literal asterisk. Implementation: convert each glob to a regex once
  at load time.

#### 7.2.4 Loader and hot-reload

Classifiers are loaded from the store at startup and refreshed every
30 seconds. A refresh that fails keeps the previous matcherSet in place
(fail-stale, not fail-empty — empty would silently disable all dataflow
policies).

```go
func (c *RuleBasedClassifier) refreshLoop(ctx context.Context) {
    ticker := time.NewTicker(30 * time.Second)
    defer ticker.Stop()
    for {
        select {
        case <-ctx.Done():
            return
        case <-ticker.C:
            ms, err := c.loadAndBuild(ctx)
            if err != nil {
                c.log.Error("classifier refresh failed; keeping previous set",
                    "error", err)
                c.metrics.refreshErrors.Inc()
                continue
            }
            c.matchers.Store(ms)
        }
    }
}
```

Considerations:
- Initial load is synchronous at process startup; a load failure at boot
  is fatal (don't start serving with an empty classifier).
- Refresh cadence is 30s; live edits propagate within that window.
- Pub/sub-driven invalidation is a future optimization if 30s is too
  slow operationally.

#### 7.2.5 Integration into processor

Classification is an enricher step in collector-server's processor.
File: `apps/collector-server/internal/processor/enricher/capability.go`
(new).

```go
type CapabilityEnricher struct {
    classifier capability.Classifier
    log        *slog.Logger
}

func (e *CapabilityEnricher) Enrich(
    ctx context.Context, evt *event.Event, data any,
) error {
    caps := e.classifier.Classify(ctx, evt)
    evt.Payload.Capabilities = caps  // new field, see 7.2.6
    return nil
}
```

The enricher pipeline registers the new enricher last in its chain so
prior enrichers (system, asset, identity) have populated whatever fields
the classifier needs.

#### 7.2.6 New field on event payload

Reference: `apps/shared/event/`.

Add `Capabilities []string` to the event payload struct. Persistence:
- Serialized into the events table as a sidecar via the new
  `event_capabilities` table (written by the existing `ExportEvent` path,
  in a new step after the main event insert)
- Surfaced to BuildEventRequest as an in-memory field on the event

### 7.3 Cedar integration

#### 7.3.1 New context attributes

Modify `apps/shared/cedar/eventscope.go`:

```go
// EventInput already carries the per-event shape. Add:
type EventInput struct {
    // … existing fields …
    Capabilities []string  // capabilities of THIS event
}

// In BuildEventRequest:
contextAttrs["current_event_capabilities"] =
    capabilitiesAsSet(input.Capabilities)

// trace_capabilities_observed remains absent here — it's lazy-loaded
// by the evaluator and set on the Cedar Request only when at least one
// rule references it.
```

`trace_capabilities_observed` is added to the projection at evaluator
load time, parallel to how `trace_threat_severities` works today.

#### 7.3.2 Evaluator changes

File: `apps/collector-server/internal/enforcement/evaluator.go`.

Extend the lazy-load gate to handle the new attribute:

```go
const traceCapabilitiesVar = "trace_capabilities_observed"

func rulesNeedTraceCapabilities(rules []EvaluationRule) bool {
    for _, r := range rules {
        if strings.Contains(r.CedarPolicy, traceCapabilitiesVar) {
            return true
        }
    }
    return false
}

// In Evaluate, alongside the existing trace_threat_severities load:
var traceCaps []string
if input.TraceID != "" && rulesNeedTraceCapabilities(rules) {
    tc, err := e.store.GetTraceCapabilities(ctx, input.TraceID, input.EventID)
    if err != nil {
        e.logger.Error("Failed to load trace capabilities", "error", err)
    } else {
        traceCaps = tc
    }
}

req, entities := cedar.BuildEventRequest(toCedarEventInput(
    input, traceThreatSeverities, traceCaps,
))
```

Pass-through to BuildEventRequest extends with the new slice; the cedar
package projects it onto the context record.

#### 7.3.3 New Store method

```go
// GetTraceCapabilities returns the deduped capability set for all
// events on this trace strictly prior to currentEventID. We exclude the
// current event so policies can express "current is X AND prior contains
// Y, Z" without the current event polluting the prior set.
func (s *PGStore) GetTraceCapabilities(
    ctx context.Context, traceID, currentEventID string,
) ([]string, error) {
    rows, err := s.pool.Query(ctx, `
        SELECT DISTINCT unnest(capabilities) AS capability
        FROM event_capabilities
        WHERE trace_id = $1
          AND event_id <> $2
        ORDER BY capability
    `, traceID, currentEventID)
    // … standard pgx.CollectRows pattern …
}
```

Performance: `idx_event_capabilities_trace` supports the trace_id
predicate; the dedup happens in Postgres via DISTINCT. For typical
trace sizes (tens of events), this returns in <5ms. If profiling shows
this is hot, denormalize to a `trace_capability_state(trace_id,
capabilities text[])` table updated on each event insert via UPSERT.

#### 7.3.4 Cedar schema registration

The Cedar runtime accepts free-form attribute reads today (it surfaces
typos as eval-time errors, not save-time). The schema-aware validation
work mentioned in the roadmap doc would catch typos at save time. For
this subsystem, register the two new attributes in whatever schema
artifact the parser consumes.

### 7.4 Customer authoring surface

#### 7.4.1 API endpoints (api-server)

Path: `apps/api-server/api/v1/capabilities.go` (new)

```
GET    /v1/capability-categories
POST   /v1/capability-categories               (404 if attempting to override managed)
PATCH  /v1/capability-categories/{id}          (403 on managed)
DELETE /v1/capability-categories/{id}          (403 on managed)

GET    /v1/capability-classifiers
POST   /v1/capability-classifiers
PATCH  /v1/capability-classifiers/{id}         (403 on managed)
DELETE /v1/capability-classifiers/{id}         (403 on managed)

GET    /v1/capability-classifiers/test         (dry-run classifier — see 7.4.3)
```

Authoring of dataflow Cedar policies reuses the existing
`/v1/security-profiles` endpoints. No new API surface needed for the
policy itself; the new context attributes are available to any customer
profile.

#### 7.4.2 Managed seed data

A migration ships an initial taxonomy. Categories:

| category_id | display_name | description |
|---|---|---|
| `private_data` | Private Data Access | Reads from sources known to contain credentials, PII, secrets, or financial records |
| `untrusted_input` | Untrusted Input | Processes content originating from external/uncontrolled sources |
| `exfiltration` | Exfiltration | Sends data to a destination outside the organization's control |
| `internal_filesystem_write` | Internal Filesystem Write | Writes to a path on the local filesystem |
| `database_query` | Database Query | Executes a query against a structured database |
| `external_api_call` | External API Call | Calls an API on a non-allowlisted domain |
| `code_execution` | Code Execution | Executes shell or arbitrary code |
| `credential_handling` | Credential Handling | Reads or writes credential material |

Classifiers (initial seed — non-exhaustive, drawn from existing
governance policy patterns):

```
private_data:
  tool_uri_exact     "tool://Read"     (Claude Code)  +  input_pattern "*.ssh*"
  tool_uri_exact     "tool://Read"                       input_pattern "*.aws/credentials*"
  tool_uri_exact     "tool://Read"                       input_pattern "*/etc/shadow*"
  tool_uri_exact     "tool://Read"                       input_pattern "*.env"
  mcp_method_exact   "tools/call"  on  mcp_server "aws_secrets_manager"

untrusted_input:
  tool_uri_exact     "tool://WebFetch"
  tool_uri_exact     "tool://WebSearch"
  mcp_server_exact   "github"  +  mcp_method "get_issue_comments"
  event_name_exact   "user_prompt"   (when text contains URL or attachment indicators)

exfiltration:
  tool_uri_exact     "tool://Bash"  +  input_pattern "curl *"
  tool_uri_exact     "tool://Bash"  +  input_pattern "wget *"
  tool_uri_exact     "tool://Bash"  +  input_pattern "*| nc *"
  mcp_server_exact   "slack"  +  mcp_method "send_message"
  mcp_server_exact   "gmail"  +  mcp_method "send_email"
  event_name_exact   "api.request"   (when URL is outside allowlisted domains)

code_execution:
  tool_uri_glob      "tool://*Bash*"
  tool_uri_glob      "tool://*Shell*"
  tool_uri_glob      "tool://*Exec*"

internal_filesystem_write:
  tool_uri_exact     "tool://Write"
  tool_uri_exact     "tool://Edit"
  tool_uri_exact     "tool://NotebookEdit"
```

#### 7.4.3 Dry-run / test endpoint

`GET /v1/capability-classifiers/test?event_id=<uuid>` returns:

```json
{
  "event": { "event_id": "...", "tool_uri": "tool://Read", ... },
  "classifications": [
    {
      "category_id": "private_data",
      "matched_by_classifier_id": "...",
      "match_type": "tool_input_pattern",
      "match_value": "*.ssh/id_rsa*"
    }
  ],
  "unmatched_match_types": ["mcp_server_exact", "event_name_exact"]
}
```

Lets policy authors verify their taxonomy edits before relying on them.

### 7.5 Example policies

#### 7.5.1 Inline lethal trifecta block

```cedar
forbid(principal, action, resource)
when {
  context.current_event_capabilities.contains("exfiltration") &&
  context.trace_capabilities_observed.contains("untrusted_input") &&
  context.trace_capabilities_observed.contains("private_data")
};
```

#### 7.5.2 PHI must not flow to public bucket

```cedar
forbid(principal, action, resource)
when {
  context.current_event_capabilities.contains("public_bucket_write") &&
  context.trace_capabilities_observed.contains("phi_access")
};
```

Requires customer to define `phi_access` category and
`public_bucket_write` category, plus classifiers for each.

#### 7.5.3 Quarantine sessions that touched a denied asset

Composes with the existing `has_denied_asset` mechanism:

```cedar
forbid(principal, action, resource)
when {
  (context.has_denied_asset == true ||
   context.trace_capabilities_observed.contains("denied_asset_touch")) &&
  context.current_event_capabilities.contains("exfiltration")
};
```

#### 7.5.4 Org-scoped strict dataflow

```cedar
forbid(principal, action, resource)
when {
  principal.organization_id == "regulated_business_unit" &&
  context.current_event_capabilities.contains("exfiltration") &&
  context.trace_capabilities_observed.contains("private_data")
};
```

Drops one leg of the trifecta for an org with stricter rules — for the
regulated org, P+E alone is enough to block; U becomes optional.

---

## 8. Performance and Operational Concerns

### 8.1 Latency budget

Targets, measured on the enforcement hot path:

| Stage | p50 | p95 | p99 |
|---|---|---|---|
| Classifier.Classify (per event) | <1ms | <5ms | <10ms |
| GetTraceCapabilities lookup (when needed) | <5ms | <20ms | <50ms |
| Full enforcement evaluate (incl. classification, Cedar eval) | <20ms | <50ms | <100ms |

Existing enforcement evaluate p95 is ~10-30ms based on the benchmark file
I observed (`evaluator_bench_test.go`). Adding the new lazy-load stage
should keep p95 well under 100ms, which is the practical ceiling for
hook-blocking latency a user would tolerate.

### 8.2 Metrics

New Prometheus metrics:

| Metric | Labels | Purpose |
|---|---|---|
| `capability_classifier_latency_seconds` | (none) | Histogram of per-event classification time |
| `capability_classifier_events_total` | result={matched,unmatched} | Coverage tracking |
| `capability_classifier_capabilities_per_event` | (none) | Distribution of cardinality |
| `capability_classifier_refresh_errors_total` | (none) | Loader health |
| `enforcement_trace_capabilities_loaded_total` | result={hit,miss,error} | Lazy-load behavior |
| `dataflow_policy_decisions_total` | decision={allow,deny}, profile_id | Authoring outcomes |

### 8.3 Logging and alerts

- INFO log on every refresh including classifier count (post-load count
  for audit)
- WARN log on every event that ends with empty capabilities AND was a
  tool.call or mcp.* event — these are gaps in the taxonomy and surface
  via metric label `result=unmatched`
- ERROR log on classifier refresh failure (alert: rate > 1 per hour)
- ALERT on `unmatched` ratio above 25% sustained — indicates the
  taxonomy is significantly out of date

### 8.4 Storage growth

`event_capabilities` adds approximately:
- 16 bytes per event for the UUID
- ~50-200 bytes per event for the capability array (text[] with 0-5
  short strings)

At 10K events/day, this is ~1-2 MB/day or ~700 MB/year per tenant.
Tractable, but should be subject to the same retention policy as the
events table — partition or expire on the same cadence.

### 8.5 Cache strategy

Classifier internal: matcherSet held in atomic.Pointer, hot-swapped on
refresh. No per-event cache (each event's signature is essentially
unique due to input variability).

Trace capabilities cache: NOT cached at the trace level inside the
evaluator. The lookup is per-Evaluate-call and the result is reused
across all rules in that call (already wired by the existing
trace_threat_severities pattern). Cross-call caching is wrong here
because every new event updates the trace's capability set.

---

## 9. Alternatives Considered

### 9.1 LLM-based real-time classifier

**Rejected.** Classifier latency budget is 5ms p95. LLM inference is
3-4 orders of magnitude slower. The post-hoc Phase 1 extraction can
remain the more nuanced source-of-truth; the real-time path uses
deterministic rules. The two coexist; their results can be reconciled
in dashboards.

### 9.2 Client-side classifier (in endpoint-collector)

**Rejected for v1.** Tempting because it could classify before the
network hop. But: distributing the taxonomy to every endpoint, keeping
it in sync, and dealing with stale clients adds operational complexity
that outweighs the latency win at this scale. Worth revisiting if
end-to-end latency becomes a bottleneck.

### 9.3 Use existing Phase 1 enrichment

**Rejected.** Phase 1 runs in events-analyzer on a 5-minute ticker. Its
output lands too late for inline blocking, by design. The whole point
of the new subsystem is to do classification synchronously.

### 9.4 Cedar entities instead of context attributes

Modeling capabilities as Cedar entities (e.g., `Capability::"private_data"`
as a parent of the resource) is arguably more "Cedar-idiomatic." But
the existing platform uses context attributes for similar pre-computed
signals (`has_denied_asset`, `trace_threat_severities`). Consistency
wins; keep with context attributes.

### 9.5 Redis-backed per-trace capability state

For larger scale, an in-memory store (Redis or similar) keyed by
trace_id is faster than Postgres lookups. **Deferred.** Postgres with
the GIN index meets the latency target at expected event volume. If
profiling later shows the lookup hot, the abstraction is clean enough
to swap the store implementation.

### 9.6 Composite classifiers as a first-class concept

The data model treats classifiers as flat OR matchers. Composite
matchers ("Tool::Read AND input contains *.ssh*") are useful for
precision. **Deferred to v2.** The over-tag from flat OR biases toward
fail-closed on classification, which is acceptable for v1 and easier to
reason about.

### 9.7 Tainting / dataflow propagation

True dataflow analysis would track that the output of WebFetch flowed
into the input of Bash, and tag Bash with `untrusted_input` for that
reason. **Out of scope.** The current proposal infers dataflow from
composition (what capabilities have been exercised), not from data
lineage. Lineage is a much bigger feature with its own subsystem.

---

## 10. Migration and Rollout Plan

### Phase A — Schema and taxonomy seed (Week 1)

- Migration: create `capability_categories`, `capability_classifiers`,
  `event_capabilities`
- Migration: seed managed categories and classifiers
- Code: ClassifierStore interface + PGStore implementation
- No classifier integration yet, no policy surface yet
- Tests: schema integrity, seed data correctness

### Phase B — Classifier integrated, no policy authoring (Week 2-3)

- Code: `apps/shared/capability/` package, RuleBasedClassifier
  implementation, hot-reload loop
- Code: CapabilityEnricher in collector-server processor
- Code: persistence of capabilities into `event_capabilities`
- Metrics + logging wired
- Tests: classifier unit tests, integration test that ingests an event
  and verifies capability persistence
- Behavior: every event is classified and capabilities stored, but no
  Cedar policies reference them yet

### Phase C — Cedar surface, no UI (Week 4)

- Code: `current_event_capabilities` projected into BuildEventRequest
- Code: `trace_capabilities_observed` lazy-loaded in evaluator
- Code: GetTraceCapabilities Store method
- Tests: full classify → store → load → evaluate loop, including the
  trifecta example
- Docs: extend `docs/cedar-policies.md` with the new attributes and
  recipe policies
- Behavior: customers can hand-author dataflow policies via the existing
  Cedar surface

### Phase D — Customer authoring API (Week 5-6)

- Code: API endpoints for category and classifier CRUD
- Code: dry-run test endpoint
- Code: managed-vs-customer enforcement (403 on managed edits)
- Tests: API integration tests covering authorization
- Docs: customer-facing API documentation

### Phase E — Optional UI work (Week 7+)

UI not in scope of the api-poc repo. Mention only as a downstream
dependency.

### 10.1 Rollout safety

- The subsystem is **opt-in per policy**. Until a customer authors a
  Cedar policy that references the new attributes, the lazy-load stays
  cold and the system's runtime behavior is unchanged. New attributes
  add zero latency to existing policies.
- Classifier latency is bounded; even a totally misconfigured taxonomy
  can't deny anything inline (because no policy references it).
- A buggy classifier that misclassifies events causes false-positive or
  false-negative policy matches but cannot crash the enforcement path
  (errors logged and skipped per platform convention).

### 10.2 Backward compatibility

- All schema additions are non-destructive. No existing column or row
  changes meaning.
- The new Cedar attributes are additive. Policies that don't reference
  them are unaffected.
- TRIFECTA-003 and other post-hoc detectors keep running. They become
  the audit backstop for cases where the inline classifier missed
  something the LLM extraction caught.

---

## 11. Open Questions

1. **Composite classifier semantics.** Flat OR is the v1 default. Should
   we ship a way to express "must match all of these" (AND across rows)
   from day one? Recommendation: no, defer to v2 once we see how often
   the over-tag from OR causes FPs.

2. **Capability hierarchy.** Should `phi_access` be a subtype of
   `private_data` such that a policy gating on `private_data` fires for
   `phi_access` events automatically? Cedar doesn't natively support
   subtype matching on Set\<String\> membership. Workaround: customers
   write `contains("private_data") || contains("phi_access")`. Defer
   first-class hierarchy to v2.

3. **Multi-capability events.** A `Bash` event running
   `curl https://untrusted.com | base64 > /tmp/output` exercises
   `untrusted_input` (the curl source), `exfiltration` (the curl
   destination if outside allowlist), and `internal_filesystem_write`
   (the > redirect) in one event. The data model supports this (array of
   capabilities per event), but policy authoring needs to handle it:
   `current_event_capabilities.contains("exfiltration")` matches even if
   other capabilities are also present. This is the intended semantic;
   document clearly.

4. **Confidence levels.** Some classifications are certain (Slack MCP
   send_message is always exfiltration). Others are probabilistic
   (a Bash command containing the string "credential" might be
   credential_handling, might be talking about credentials in a
   comment). v1 makes everything binary. v2 could add a confidence
   field and let policies threshold on it.

5. **Self-referential capabilities.** Should "denied_asset_touch" be a
   first-class capability category derivable from
   `has_denied_asset==true`? It would let policies express "after a
   denied asset, ..." declaratively. Trivial to add as a derived
   classifier on context state. Worth seeding alongside the others.

6. **Trace context for non-hook events.** OTLP-only deployments without
   propagated trace context get `{}` for `trace_capabilities_observed`.
   Same caveat as `trace_threat_severities`. Worth documenting in the
   recipe doc.

7. **Time-decay of capability state.** Currently `GetTraceCapabilities`
   returns all capabilities ever observed on the trace. For long-lived
   sessions, should there be a sliding window? Recommendation: no,
   accumulate within trace. New trace_id = clean slate is the natural
   reset.

8. **Customer extension to managed classifiers.** Can a customer
   override a managed classifier (e.g., they don't consider `Bash + curl`
   to be exfiltration in their threat model)? v1: no overrides; the
   customer can author additional classifiers but not edit managed ones.
   They can author a *policy* that ignores the `exfiltration` capability
   when other conditions hold. v2: per-tenant overrides.

---

## 12. Testing Strategy

### 12.1 Unit tests

Per package:

- `apps/shared/capability/classifier_test.go` — each match_type
  exercised; priority ordering; empty event; multi-capability event;
  unknown event type
- `apps/shared/capability/match_test.go` — glob/regex edge cases
  matching Cedar's `like` semantics
- `apps/shared/capability/loader_test.go` — refresh failure handling;
  empty result set; concurrent refresh + classify

### 12.2 Integration tests

Per test directory:

- `apps/collector-server/integration_test/capability_classification_test.go`
  — full ingest → classify → persist → query → evaluate loop with the
  trifecta example
- `apps/api-server/integration_test/capability_api_test.go` — CRUD on
  categories and classifiers; managed-vs-customer 403s; dry-run endpoint

### 12.3 Benchmarks

- `apps/shared/capability/classifier_bench_test.go` — classify N=1000
  events of varied shape against a taxonomy of 100, 500, 1000 classifiers
- `apps/collector-server/internal/enforcement/evaluator_bench_test.go`
  — extend existing bench with a trifecta-shaped policy that references
  both new attributes; measure overhead vs. baseline

### 12.4 Corpus tests

A new test corpus of known dataflow patterns (some malicious, some
benign) replayed through the full pipeline. Verifies the inline
classifier produces sensible classifications and policies fire as
expected. Compare against the post-hoc Phase 1 results — divergences
are interesting and worth surfacing.

### 12.5 Property tests

- Classification is order-independent (classifying the same event twice
  always yields the same set)
- Adding a classifier monotonically adds capabilities to matching events
  (never removes them, never reorders)
- An event with empty input never matches `tool_input_pattern`
  classifiers

---

## 13. Risks and Mitigations

| Risk | Severity | Likelihood | Mitigation |
|---|---|---|---|
| Classifier latency exceeds budget at high tenant taxonomy size | M | M | Bound classifier count (warn at 100, alert at 500); compile patterns once at load; benchmark before shipping |
| Customer-authored classifier over-tags and breaks legit traffic | M | H | Dry-run endpoint; alert mode default for new policies; documented testing flow |
| Customer-authored classifier under-tags and provides false security | M | H | Coverage metric on unmatched events; alert on unmatched ratio above threshold; managed seed catches common cases |
| GetTraceCapabilities query becomes hot at scale | L | M | GIN index in v1; promote to denormalized state table or Redis in v2 if needed |
| Race: two events on same trace classified concurrently produce inconsistent state | L | L | Hook events are serialized per-agent by construction; cross-IDE concurrency is rare; race produces over- not under-tag (fail-safe direction) |
| Schema migration on `event_capabilities` blocks reads on large tenants | M | L | Standard CONCURRENT index creation; off-hours rollout |
| Lazy-load Cedar text scan misses a reference due to renaming | L | L | Match the existing trace_threat_severities pattern; cover with unit tests for both attribute name lookups |
| Customer changes taxonomy in a way that retroactively changes the meaning of historical findings | L | M | event_capabilities is point-in-time (classified_at column); analytics queries on historical traces use the capabilities as they were classified, not the current taxonomy |

The highest-residual-risk item is over- or under-tagging by customer-authored classifiers. Both are mitigated by alert mode being the safe default for new policies and by surfacing coverage metrics prominently.

---

## 14. Future Work

Items deliberately out of scope for v1 but worth tracking:

- **CC-3 integration:** when the generic lazy-load registry lands,
  refactor the new attribute load to use it. Mechanical change.
- **Cross-session capability tracking:** join `event_capabilities` on
  `principal.user_id` instead of `trace_id` to express "user has done
  exfiltration on any session in the last 24h." Builds directly on this
  infrastructure plus CC-3.
- **Tainting / dataflow propagation.** Track which data flowed where,
  not just what capabilities were exercised. Materially more complex,
  but the same Cedar surface could expose taint sets.
- **LLM-assisted taxonomy proposals.** Offer customers a UI flow where
  unclassified tools (surfaced via metrics) are run through an LLM that
  proposes capability tags, which the customer reviews. Closes the
  taxonomy gap proactively.
- **Capability hierarchy.** First-class subtype relationships between
  categories.
- **Composite classifiers.** AND-semantics across match conditions for
  more precise tagging.
- **Per-tenant overrides of managed classifiers.**
- **Streaming refresh.** Replace the 30s ticker with pub/sub on
  classifier-table changes.

---

## 15. Summary

This design adds a real-time capability classification layer and two
new Cedar context attributes to enable inline enforcement of dataflow
policies. The trifecta pattern becomes one specific authored policy; the
broader product surface is **dataflow policy as a first-class
authoring capability**.

The system is opt-in per policy, fail-open by default, classifier-driven
in real time, and coexists with the existing post-hoc detection pipeline
(which remains the audit-trail backstop for cases requiring LLM-grade
nuance).

Estimated engineering effort: 4-6 weeks for Phases A–D (Cedar surface +
authoring API). UI work in Phase E is additional and lives outside the
api-poc repo.

Recommended Phase 2 priority alongside the cross-session denial-spike
work — both build on similar infrastructure and benefit from a shared
design conversation.
