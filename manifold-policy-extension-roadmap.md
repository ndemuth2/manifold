# Manifold api-poc — Policy Extension Roadmap

Engineering report on the platform changes needed to enable four proposed
policy patterns. Based on investigation of `~/api-poc` (snapshot 2026-06-05,
`main` at `f9312aba`).

This is a companion to `manifold-blocking-capabilities.md` which documents the
current state. This document describes what would need to be built on top of
that to support the proposed use cases.

---

## Executive Summary

Four policy patterns were proposed. None is fully supported today. They share
several cross-cutting infrastructure needs, and the right build order minimizes
duplicate work.

| # | Use case | Buildable today (degraded) | Full version effort |
|---|---|---|---|
| 1 | Denial-spike as threat signal (within-session) | Partial (signal exists, detector missing) | S — Go detector + custom Cedar policy you already drafted |
| 1b | Denial-spike across sessions (same actor) | No | M — new Cedar context attribute on a non-trace join key |
| 2 | Risk-informed governance (deny based on live risk) | No | S–M depending on interpretation |
| 3 | Group risk threshold arms policies | No (only static-armed orgs possible today) | M — group hierarchy + risk aggregator + context projection |
| 4 | Threat-informed auto-quarantine with review | No (manual quarantine only) | M–L — new state-mutation subsystem |

**Strong recommendation: build the cross-cutting infrastructure first.** Three
small platform extensions (group hierarchy wiring, per-asset risk projection,
generalized non-trace context attributes) unlock three of the four use cases.
Doing them as one-off pieces inside each feature would duplicate work and
fragment the design.

---

## Cross-Cutting Infrastructure

Five platform-level capabilities recur across the use cases. Each is a
prerequisite for one or more features and is worth scoping on its own merits.

### CC-1: Wire the reserved Cedar group hierarchy (XS, ~1-2 days)

**Status:** The schema reserves `Agent in [OrgUnit, Tenant]` but
`BuildEventRequest` doesn't populate parent UIDs on the Agent entity.
Documented at `apps/shared/cedar/eventscope.go:139-141`. Rules like
`principal in OrgUnit::"X"` parse and save but never match at runtime.

**Work:**
- `apps/shared/cedar/eventscope.go` — extend `BuildEventRequest` to read
  org / tenant / project parent UIDs from the principal's actor data and
  attach them to the Agent entity's `Parents` field
- `apps/shared/inventory/` — confirm where the inventory side already tracks
  org/tenant relationships (verify via `principal.organization_id` data flow)
- Tests covering the `principal in OrgUnit::"…"` rule shape end-to-end

**Unblocks:** Use cases 3 and 4 cleanly; sharpens the static-armed-org pattern
that's possible today.

**Risk:** Low. The schema is already declared; this is filling in a
data-population gap. No data model changes.

---

### CC-2: Surface per-asset exposure score on Cedar context (S, ~1 PR)

**Status:** `asset-enricher` writes exposure scores to `inventory_enrichments`
keyed on URI + `'exposure_score'` key. `LookupAssets` in the enforcement path
(`pgstore.go:77`) only pulls `{URI, EntityType, GovernanceStatus}` — the
exposure score is computed but invisible to inline Cedar evaluation.

**Work:**
1. **Migration:** add a denormalized exposure column to `inventory_governance`,
   OR have `LookupAssets` JOIN `inventory_enrichments` (pulling
   `'exposure_score'` and `'exposure_category'` rows). JOIN is cleaner; the
   score is computed asynchronously and would land slightly stale either way.
2. **`apps/shared/inventory/asset_context.go`** — extend `AssetContext` with
   `ExposureScore int` and `ExposureCategory string`. All three consumers
   (collector-server enforcement, events-analyzer governance, shared cedar
   EventInput.Assets) pick up the new fields automatically.
3. **`apps/shared/cedar/eventscope.go`** — pre-compute and project two new
   `EventContext` attributes:
   - `context.max_asset_exposure_score: Long` — max across all linked assets
   - `context.max_asset_exposure_category: String` — `"low" | "moderate" | "high" | "critical"`
4. **Schema definition** — register the new attributes in the Cedar schema
   so the parser knows about them at policy save time.
5. **Tests** — extend `evaluator_test.go` and `evaluator_bench_test.go` with
   the new context shape; benchmark that the JOIN doesn't materially affect
   evaluation latency.
6. **`docs/cedar-policies.md`** — document the new context fields.

**Pattern to follow:** `has_denied_asset` (`eventscope.go`), which is the
existing pre-computed boolean projected from `Assets[*].GovernanceStatus`.
This is the same shape with a numeric and a string instead of a boolean.

**Unblocks:** Use case 2 entirely. Provides a primitive useful for Use case 3
(group risk can be derived in part from per-asset scores).

**Risk:** Low-medium. JOIN onto enrichments adds one query per Evaluate call.
Benchmark before shipping. Consider denormalization onto `inventory_governance`
if hot-path latency suffers (asset-enricher already writes both tables for the
GOV-002 path, so the write-side cost is incremental).

---

### CC-3: Generalize lazy-loaded context attributes to non-trace join keys (S, ~1 PR)

**Status:** `trace_threat_severities` is the only lazy-loaded Cedar context
attribute. The infrastructure for it lives in three places:

- `apps/collector-server/internal/enforcement/cedar.go:17-20` — text-scan that
  decides whether to load
- `apps/collector-server/internal/enforcement/evaluator.go:135-160` — the
  load gate
- `apps/collector-server/internal/enforcement/pgstore.go:55-73` —
  `GetTraceContext` SQL

The pattern works. It needs to be cloned for non-trace join keys (`user_id`,
`hostname`, `organization_id`) so attributes like
`principal_recent_denial_count` or `org_critical_asset_count` become
expressible.

**Work:**
1. **Refactor** the lazy-load mechanism into a registry of attribute
   descriptors, each carrying:
   - The Cedar attribute name (e.g., `"actor_recent_denial_count"`)
   - The text-scan token to match
   - A `LoadFn(ctx, EvalInput) (cedarValue, error)` callback
   - The Cedar type (Long / String / Set\<String\>)
2. **New Store methods** on `PGStore` for each new lookup, joined on the
   relevant non-trace key. Examples:
   - `GetActorRecentDenialCount(ctx, userID, since) int` — for denial-spike
     cross-session (Use case 1b)
   - `GetOrgRiskAggregate(ctx, orgID) struct{...}` — for group risk (Use case 3)
3. **EventContext projection** — add the new attributes with sensible defaults
   (0, "", empty set) per the platform's existing convention.
4. **Tests + benchmarks** — verify each new attribute pays zero cost when
   unreferenced, matches the trace_threat_severities semantics.

**Unblocks:** Use case 1b (denial-spike cross-session), Use case 3 (group
risk), and potentially Use case 4 (group-scoped quarantine queries).

**Risk:** Low. Refactor of working infrastructure; behavior unchanged for
existing trace_threat_severities consumers if done correctly.

---

### CC-4: Group-level risk aggregation (S–M, depends on aggregation scope)

**Status:** `asset-enricher` computes per-asset exposure. `api-server` has
`RiskStats` for UI rollups (`store/types.go:197`). No aggregation that's
re-readable from the enforcement path or persisted in a way that supports
real-time reads.

**Work options:**

**Option A — Compute on read (simpler):**
Add SQL to `GetOrgRiskAggregate` (the new method from CC-3) that aggregates
exposure scores on the fly:
```sql
SELECT
  MAX(score) AS max_score,
  PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY score) AS p95_score,
  COUNT(*) FILTER (WHERE score >= 76) AS critical_count
FROM inventory_enrichments_exposure_view
WHERE organization_id = $1;
```
Cheap per-call. Stale only by however stale the underlying enrichments are.
Suitable while aggregate is read infrequently.

**Option B — Materialize as a new enrichment step (more work, more capacity):**
Add a `GroupRiskAggregateStep` to the asset-enricher workflow that, after
per-asset exposure is computed, writes group-level aggregates to a new
`group_risk_aggregates` table keyed by `(group_type, group_id)`. Reads at
enforcement time become a single keyed lookup.

**Recommendation:** Start with Option A; promote to Option B only if
profiling shows the on-read aggregation is hot.

**Unblocks:** Use case 3.

**Risk:** Medium for Option B — introduces a new persistence target with its
own freshness semantics. Low for Option A.

---

### CC-5: Generic state-mutation subsystem with TTL and review (M–L, real subsystem)

**Status:** No code today reacts to events with persistent state changes.
`inventory_governance` is mutated only by admin handlers. The audit log
captures admin mutations but offers no review workflow on top.

This is the **biggest piece of new infrastructure**, and the platform is not
currently shaped for it. The Cedar evaluator is fundamentally per-event
read-only; state mutation is a separate plane. Treat it as such.

**Work — new subsystem in its own service or as a worker on events-analyzer:**

1. **Schema changes on `inventory_governance`** — add lifecycle columns:
   ```sql
   ALTER TABLE inventory_governance
     ADD COLUMN auto_applied BOOLEAN NOT NULL DEFAULT FALSE,
     ADD COLUMN applied_by_finding_id UUID NULL REFERENCES events_analyzer_findings(id),
     ADD COLUMN expires_at TIMESTAMPTZ NULL,
     ADD COLUMN reviewed_by TEXT NULL,
     ADD COLUMN reviewed_at TIMESTAMPTZ NULL,
     ADD COLUMN review_decision TEXT NULL CHECK (review_decision IN ('confirmed', 'reversed', NULL));
   ```
   Status enum stays the same (denied means denied regardless of how it got
   there). Lifecycle columns disambiguate auto vs. admin-applied and carry
   review state.

2. **State-mutation worker** (new River worker or a new service):
   - Reads from a `quarantine.proposed` River job queue
   - Validates against guardrails (rate limits, fanout caps, allowlisted
     target shapes)
   - Writes `inventory_governance` rows with `auto_applied=TRUE` and a
     conservative `expires_at`
   - Emits audit log entries via existing audit infrastructure

3. **Sweeper** (in `events-analyzer` or new):
   - Periodic scan over `events_analyzer_findings` for new high/critical
     findings with `auto_quarantine_eligible=TRUE` (new column on
     security_profiles, opt-in per profile)
   - Decides what to quarantine using a per-profile decision matrix
   - Publishes `quarantine.proposed` River jobs

4. **Auto-reversal worker:**
   - Periodic scan for rows with `expires_at < NOW() AND reviewed_at IS NULL`
   - Reverses them (re-mutates `inventory_governance` back to prior state)
   - Emits audit log entry

5. **Review API endpoints on api-server:**
   - `GET /v1/governance/pending-review` — list auto-applied entries awaiting review
   - `POST /v1/governance/{uri}/confirm` — converts auto-applied to permanent
   - `POST /v1/governance/{uri}/reverse` — reverses immediately, audit-trail captured
   - `GET /v1/governance/{uri}/history` — full lifecycle for an entry

6. **Guardrails (load-bearing for safety):**
   - Per-window rate limit on auto-quarantine writes (e.g., max 50 URIs in
     a 1h window across the whole platform)
   - Per-profile fanout cap (e.g., a single trigger can't quarantine more
     than 10 URIs)
   - Allowlist of entity types eligible for auto-action (e.g., MCP servers
     and individual agents — not "all agents in org")
   - Dry-run mode toggleable per profile that writes proposed actions to the
     review queue without applying them

**Unblocks:** Use case 4 entirely. Foundational for any future "the system
acts on its own findings" pattern.

**Risk:** High operational risk, the only piece in this report with real
blast-radius concerns. A buggy auto-quarantine that fan-outs incorrectly is
a real incident. Guardrails are not optional. Dry-run mode + slow rollout +
per-profile opt-in are not optional either.

---

## Use Case 1: Denial-Spike as Threat Signal

### Goal

A spike in attempted (already-blocked) governance violations within a trace
should itself fire a high-severity finding, escalating the session to a
permanent block via the existing `trace_threat_severities` bridge.

### What exists

- Denied events stored with `IsBlocked=true`, `SecurityProfileID`,
  `BlockingReason` on `Payload` (`processor.go` enforcement branch)
- Baseline anomaly machinery: `baseline.Manager` with z-score detection,
  `MetricRatePerMinute` metric type, `DefaultAnomalyThreshold = 3.0`,
  `MinSamplesForAnomaly = 10` (`apps/events-analyzer/internal/baseline/`)
- Custom Cedar policy referencing `trace_threat_severities` (already drafted)

### What's missing

- A behavioral detector that scans the `IsBlocked=true` slice, groups by
  trace_id (and actor for evidence), feeds rate-per-minute into the baseline
  manager, and writes a Finding when anomalous

### Work (in-session variant)

**1. New detector file:** `apps/events-analyzer/internal/analyzer/rules/denial_spike_threats.go` (~150 LOC)
- Model on existing `analyzeSandboxRecon` shape (`destructive_threats.go:1031`)
- Query: blocked events grouped by `trace_id`, optionally subgrouped by
  `actor.user_id` and `SecurityProfileID` for evidence richness
- Feed `rate_per_minute` to `baseline.Manager.IsAnomalous(traceID, MetricRatePerMinute, count)`
- On anomaly, write Finding:
  - `profile_id` = new profile, e.g., `"BEHAV-014"` (assign next-in-sequence)
  - `severity` = `"high"` (so it matches `.contains("high")` Cedar gates)
  - `trace_id` = the offending trace
  - `evidence` = denied_count, window, top SecurityProfileIDs, top actors

**2. New profile seed migration:** create `BEHAV-014 Governance Denial Spike`
in `security_profiles` with `finding_type='threat'`, `severity='high'`,
`category='BEHAV'`, `enabled=true`.

**3. Custom Cedar policy** (already drafted in previous discussion):
```cedar
forbid(principal, action, resource)
when {
  context.trace_threat_severities.contains("high") ||
  context.trace_threat_severities.contains("critical")
};
```
Seeded as a customer profile or via a new migration with
`finding_type='threat'`, `action='block'`, `cedar_policy=<above>`.

**4. Tests:** unit tests on the detector against a fixture event corpus;
integration test that exercises the full deny→spike→finding→block loop.

**Effort:** S. One Go detector + two profile rows. ~1 PR, ~1 week.

### Work (cross-session variant — same actor across IDE restarts)

**Depends on CC-3** (generic lazy-loaded context attributes).

**1. New Store method** on `enforcement/pgstore.go`:
```go
func (s *PGStore) GetActorRecentDenialCount(ctx context.Context, userID string, since time.Time) (int, error)
```
Joins on `events.actor->>'user_id'` and `events.payload->>'is_blocked'`.

**2. New Cedar context attribute:**
- `context.actor_recent_denial_count: Long` — count of blocked events for
  this user in the last N hours (N configurable, default 1)
- Optional companion: `context.actor_recent_denial_severities: Set<String>`

**3. Custom Cedar policy:**
```cedar
forbid(principal, action, resource)
when {
  context.actor_recent_denial_count >= 5
};
```

**Effort:** M. Depends on CC-3 landing first. After that, the detector itself
is small.

### Risks

- **Within-session false positives:** A user copy-pasting commands from a
  tutorial might hit five blocked patterns in quick succession (e.g., a guide
  showing destructive bash examples). Tune `MinSamplesForAnomaly` and
  z-threshold conservatively; consider a hard floor (>= N raw denials, not
  just z-score-anomalous).
- **Cross-session false positives:** A user iteratively trying to get a
  legitimate task done while bumping into a misconfigured policy can rack
  up denials. The block-the-user response is more painful than block-an-event;
  err on the side of high thresholds and short windows.

---

## Use Case 2: Risk-Informed Conditional Governance

### Goal

Deny an in-flight event based on the live risk state of the asset(s) it
touches. E.g., block tool calls against an asset whose current exposure score
is critical.

### What exists

- Per-asset exposure score in `inventory_enrichments` (sigmoid 0-100, four
  categories)
- Cedar evaluator + `BuildEventRequest` that already projects pre-computed
  fields like `has_denied_asset` from per-asset state

### What's missing

Just CC-2 (surface per-asset exposure on Cedar context). The Cedar policy
expression is trivial once the attribute is available.

### Work

**Implements CC-2 entirely.** No additional work beyond that.

### Example policies enabled

**Block tool calls touching critical-exposure assets:**
```cedar
forbid(principal, action, resource is Tool)
when {
  context.max_asset_exposure_score >= 76
};
```

**Block MCP requests to high/critical MCP servers:**
```cedar
forbid(principal, action, resource is MCPServer)
when {
  context.max_asset_exposure_category == "high" ||
  context.max_asset_exposure_category == "critical"
};
```

**Combine with org scoping:**
```cedar
forbid(principal, action, resource is Tool)
when {
  principal.organization_id == "finance" &&
  context.max_asset_exposure_score >= 51
};
```

### What this does NOT support

This is the **"current state circuit breaker"** interpretation. It does not
support:

- **Delta evaluation** — "would adding MCP X push exposure above threshold,
  so deny adding it." Requires synchronous re-enrichment subsystem, not
  reasonably buildable.
- **Aggregate fleet thresholds** — "org-wide exposure is at the cap, freeze
  new actions." Requires CC-4.
- **Gating admin actions** — there's no inline Cedar evaluator on api-server
  admin endpoints. Building one is a separate subsystem comparable in size
  to CC-5.

Discussed in detail in the previous conversation. Worth documenting these as
deliberate scope cuts.

### Effort

S. Same as CC-2.

### Risks

- **Staleness:** Exposure scores can be minutes-to-hours old depending on
  enrichment cadence. Block decisions made against stale scores are correct
  by the system's lights but might surprise users who just remediated. Show
  the scoring timestamp in the deny reason template.
- **Threshold tuning:** The sigmoid scoring is opinionated. A 76 threshold
  (boundary to "critical") may catch genuinely critical assets and also
  edge cases. Recommend starting with `>= 90` and lowering with operational
  experience, rather than starting at the category boundary.

---

## Use Case 3: Group Risk Threshold → Armed Monitoring

### Goal

When aggregate risk for a group (org, team, hostname class) crosses a
threshold, the group enters an "armed" posture: stricter Cedar policies
become active, additional behavioral detection sensitivity is engaged.

### What exists

- Per-asset risk (CC-2 surfaces it)
- `principal.organization_id` already on Cedar principal (static org scoping)
- Existing pattern of state-conditional Cedar (`trace_threat_severities`)

### What's missing

All four cross-cutting pieces, plus a behavioral-detector-sensitivity
extension that's specific to this use case.

### Work

**1. CC-1: wire group hierarchy** — so `principal in OrgUnit::"X"` works for
nested groups, not just flat `organization_id == "X"`.

**2. CC-4: group-risk aggregation** — produce per-group risk score readable
from the enforcement path.

**3. CC-3: lazy-loaded non-trace context attribute:** add
`context.group_risk_score: Long` (or `context.group_risk_category: String`)
projected from the per-group aggregation, joined on the principal's group
membership.

**4. Authored Cedar policies** that gate on the new attribute:
```cedar
forbid(principal, action, resource is Tool)
when {
  context.group_risk_category == "critical" &&
  (resource.input like "*curl *" || resource.input like "*wget *")
};
```

The "armed" semantics are emergent from the policy text: when group_risk is
critical, additional clauses match; when it's low, the same policy never
fires. No state machine outside Cedar required.

### Variant: monitoring sensitivity promotion

The above covers "armed enforcement." If the goal is also "armed monitoring"
(more aggressive behavioral detection on armed groups), that's a separate
piece:

**Option A — additional detectors:** New behavioral detectors that check
group_risk_category at the start and return early otherwise. Each is a Go
change.

**Option B — per-group threshold tuning:** Substantial refactor —
`baseline.Manager` thresholds become per-group-configurable, every detector's
threshold-read site updated to consult the per-group config. Not a
small change.

**Recommendation:** Option A. Ship a small set of "armed-mode" behavioral
detectors that gate on group state; defer the framework refactor until
there's enough authoring volume to justify it.

### Effort

M. The composite work is CC-1 + CC-3 + CC-4 + a small set of new detectors
and policies. Sequence them in that order.

### What works today (static-armed)

You can already author the policy below without any platform changes. It
provides "stricter rules for known-risky orgs" with no dynamic threshold
response — admins configure which orgs are armed.

```cedar
forbid(principal, action, resource is Tool)
when {
  principal.organization_id == "finance" &&
  (resource.input like "*curl *"
   || resource.input like "*wget *"
   || resource.input like "*| nc *")
};
```

Pairs cleanly with the trace_threat_severities bridge for "stricter rules +
lower severity bar" in known-risky orgs:

```cedar
forbid(principal, action, resource)
when {
  principal.organization_id == "finance" &&
  context.trace_threat_severities.contains("medium")
};
```

This is the closest you can get to the use case without the platform work.

### Risks

- **Over-quarantining a group due to one outlier:** A single critical-exposure
  asset shouldn't force everyone in a 200-person org into stricter mode.
  Pick aggregation function carefully (e.g., 95th percentile rather than max).
- **Hysteresis:** Threshold-based state flapping is annoying for users.
  Once a group goes armed, keep it armed for a minimum dwell time before
  re-evaluation.

---

## Use Case 4: Threat-Informed Auto-Quarantine

### Goal

A contained (blocked) threat event triggers automatic tightening of
permissions for the offending agent (and optionally its group), pending
human review.

### What exists

- Audit log infrastructure (`api/v1/audit_logs.go`, ~255 LOC) — records admin
  mutations
- `inventory_governance` table with pending/approved/denied
- GOV-002 Cedar policy that already blocks based on denied-asset state
- Manual admin path to mark URIs as denied via api-server UI

### What's missing

Everything operationally interesting: state-mutation subsystem, reactivity
trigger, review workflow, auto-expiration. The Cedar / detection side is
already what it needs to be — denied assets block via the existing GOV-002
pathway.

### Work

**Primarily implements CC-5** plus a sweeper that reads recent blocked
events and decides what to propose for quarantine.

**Sweeper logic** (in `events-analyzer` or new service):
1. Read recent events with `IsBlocked=true`, grouped by (actor.user_id, agent_uri)
2. Apply per-profile thresholds (some profiles auto-quarantine on a single
   block; others need a pattern over time)
3. Per match: compute the quarantine target set (agent URI + connected
   MCPs/skills from the triggering event's entity URIs)
4. Apply guardrails (rate limits, fanout caps, dry-run mode if configured)
5. Publish `quarantine.proposed` River jobs

**Per-profile opt-in:** Add `auto_quarantine_eligible: BOOLEAN` and
`auto_quarantine_ttl_hours: INT` columns to `security_profiles`. Default off.
GOV-003 (destructive bash) is a reasonable starting profile to opt in;
behavioral spike detectors from Use case 1 are another.

**Review UI:** Out of scope for api-poc, but the API surface needs to
support it.

### Variant: group-quarantine

Quarantining the offending agent's entire group requires CC-1 (group
hierarchy) to enumerate group members, plus fanout planning (potentially
N URIs marked denied where N = agents + connected assets). The blast-radius
risk compounds. Recommend not shipping group-quarantine in v1 — start with
agent-and-immediate-assets, gain operational confidence, then extend.

### Effort

M–L depending on how much of the review workflow ships in v1.

**Minimum viable (M):**
- Schema columns on inventory_governance
- Sweeper + state-mutation worker + auto-reversal cron
- API endpoints (list, confirm, reverse)
- Guardrails (rate limits, fanout caps, allowlists)
- Per-profile opt-in on one or two profiles

**Full version (L):**
- All of the above
- UI work
- Cross-region / multi-tenant considerations
- Integration with on-call / paging
- Group-quarantine variant

### Risks (highest of any use case in this document)

- **False-positive blast radius:** Wrong auto-quarantine on 47 production
  agents requires manual SQL surgery to reverse. Guardrails are not
  optional. Default to dry-run mode for new profiles.
- **Default-deny on unreviewed expiration:** Auto-reversal must be the
  default path when review doesn't happen. Without it, an unreviewed
  auto-quarantine becomes permanent denial — that's how customers escalate.
- **Action-at-a-distance debugging:** A user whose agent was auto-quarantined
  needs to know why. The deny reason for the subsequent block must thread
  the originating finding ID and quarantine timestamp through to the user,
  not just "GOV-002 matched."
- **Audit trail load:** A single sweeper run can write many governance
  mutations. Audit log should batch sensibly and not turn into write
  amplification.

---

## Dependency Graph

```
                    ┌─────────────────┐
                    │   CC-1: Group   │
                    │ hierarchy wiring│
                    └────────┬────────┘
                             │
                             ▼
                  ┌──────────────────────┐
                  │ CC-2: per-asset      │
                  │ exposure on context  │
                  └──────────┬───────────┘
                             │
              ┌──────────────┴──────────────┐
              │                             │
              ▼                             ▼
   ┌────────────────────┐         ┌───────────────────┐
   │ CC-3: generalize   │         │ CC-4: group risk  │
   │ lazy-load context  │         │   aggregation     │
   └─────────┬──────────┘         └─────────┬─────────┘
             │                              │
             │       ┌──────────────────────┘
             │       │
             ▼       ▼
   ┌────────────────────────┐    ┌────────────────────┐
   │ UC-1b: cross-session   │    │ UC-3: group risk   │
   │ denial-spike           │    │  armed monitoring  │
   └────────────────────────┘    └────────────────────┘

   Independent track:
   ┌──────────────────────┐
   │ CC-5: state-mutation │
   │ subsystem with TTL   │
   │ and review workflow  │
   └──────────┬───────────┘
              │
              ▼
   ┌─────────────────────────┐
   │ UC-4: threat-informed   │
   │ auto-quarantine         │
   └─────────────────────────┘

   No cross-cutting dependencies (ships standalone):
   ┌──────────────────────┐
   │ UC-1: in-session     │
   │ denial-spike         │
   └──────────────────────┘

   Pure CC-2 consumer (ships standalone after CC-2):
   ┌──────────────────────┐
   │ UC-2: risk-informed  │
   │ governance           │
   └──────────────────────┘
```

---

## Recommended Sequencing

### Phase 0 — Quick wins, no platform work (any time)

- **Author and ship the trace_threat_severities Cedar policy** documented in
  the previous discussion. Activates the bridge for all behavioral detectors
  immediately. Customer-side change only.
- **Author static-armed-org policies** for any known-risky orgs (Use case 3
  static variant). No platform changes.
- **Document the SOC procedure** for manual quarantine via existing admin UI
  (Use case 4 manual variant). No code changes.

These unlock real customer value while the platform work below is in flight.

### Phase 1 — Foundation (CC-2 + UC-1 + UC-2)

**Goal:** ship two clean wins that exercise the patterns the platform already
supports.

- **CC-2** (per-asset exposure on context) — S, ~1 week
- **UC-1 in-session detector** + the BEHAV-014 profile — S, ~1 week
- **UC-2 ships automatically** once CC-2 lands (just author the policies)

End of Phase 1: behavioral-spike escalation works within sessions, and
risk-informed inline governance works against the current exposure state.

### Phase 2 — Group abstractions (CC-1 + CC-3 + CC-4)

**Goal:** enable group-scoped reasoning across all use cases.

- **CC-1** (group hierarchy) — XS, days
- **CC-3** (generalize lazy-load) — S, ~1 week. Refactor first, then
  cross-session denial-count can ship as the first new attribute.
- **CC-4** (group risk aggregation, Option A) — S, ~1 week

End of Phase 2: UC-1b (cross-session denial-spike), UC-3 (group risk armed
mode), and the cleaner static-armed-org policies are all available.

### Phase 3 — State-mutation subsystem (CC-5 + UC-4 minimum viable)

**Goal:** ship the auto-quarantine loop with strong guardrails.

- **CC-5** (state-mutation subsystem) — M–L, ~4-6 weeks
- **UC-4 minimum viable** — bundled with CC-5

This is the highest-risk phase. Recommend:
- Land schema + API + workers first, with dry-run mode default
- Opt in GOV-003 (destructive bash) first — small blast radius, clear signal
- Run dry-run for 2-4 weeks in production, build operational confidence,
  tune thresholds
- Flip to real auto-action gradually, per-profile
- Defer group-quarantine variant to a later phase

### Phase 4 — Polish and extensions (as needed)

- Per-group behavioral-detector sensitivity (Option B from UC-3)
- Group-quarantine variant of UC-4
- UI work for review workflow
- Schema-aware Cedar validation (the docs note this is on the roadmap;
  catches typos at save time instead of evaluation time)

---

## Cross-Cutting Concerns

### Schema-aware Cedar validation
Per the Cedar authoring docs, today's parser only catches syntactic errors at
save time. Attribute typos (e.g., `context.has_dnied_asset`) pass save and
silently fail-open at evaluation. Worth landing schema-aware validation
before Phase 2 so policy authors get fast feedback as new context attributes
are added.

### Fail-open semantics
Every new attribute load path needs to follow the existing fail-open contract
(log + skip, don't crash). Document this convention prominently as new
attributes are added.

### Metric coverage
Each new attribute and detector needs its own metric for visibility into how
often it's referenced, loaded, and matched. Without metrics, silent policy
gaps are invisible. Existing precedent: `cedar_eval_errors_total`,
`decisions_total`.

### Audit trail
Both CC-5 (auto-quarantine) and any future "system mutates state" feature
need audit trail entries. Existing audit infrastructure should be the only
write path for system-driven mutations; don't bypass it for performance.

### Operational guardrails for state-mutation
Restating because it's the biggest risk in this document: any subsystem that
mutates persistent state in response to detected events needs rate limits,
fanout caps, dry-run mode, and auto-reversal-on-expiration defaults. These
are not nice-to-haves; they are the difference between a useful feature and
an outage waiting to happen.

---

## What Not To Build

A few patterns came up in discussion that are worth deliberately not pursuing
in this roadmap, because they're either ill-shaped against the platform's
architecture or risky for cost/benefit reasons:

### Pre-action risk delta evaluation (UC-2 variant B)
"Would adding MCP X push risk above threshold, so deny the add" requires
synchronous re-enrichment, which `asset-enricher` doesn't support and would
be expensive to add to the enforcement hot path. Most "adds" don't go through
a blockable hook anyway. Skip.

### Inline Cedar gate on api-server admin mutations
Different shape from the agent runtime path: human principals, admin action
UIDs, different fail-open vs. fail-closed defaults, separate audit trail.
Would need to be built from scratch as a parallel enforcement plane. Real
feature if customers want admin RBAC-with-context, but treat as a separate
project not bundled with the use cases here.

### Count-based threshold extension to trace_threat_severities
Today the variable is `Set<String>` — dedup'd. Extending to carry counts
("block after N high findings") is possible but the use cases above don't
strictly need it; they need armed/unarmed semantics. Defer until a concrete
customer need surfaces.

### Per-detector threshold runtime tuning (UC-3 variant B)
Substantial refactor of `baseline.Manager` and every behavioral detector for
limited near-term gain. The "additional armed-mode detectors" approach
(Option A of UC-3) covers the use case without the framework change.

---

## Summary

The four proposed patterns require investment in three areas of unequal size:

1. **Cedar context surface area** — small, well-shaped extensions (CC-1, CC-2,
   CC-3, CC-4 Option A). These unlock most of the policy expressiveness needed.
2. **Behavioral detector additions** — small Go changes (UC-1's denial-spike
   detector, UC-3's armed-mode detectors). Pattern is established by existing
   `*_threats.go` files.
3. **State-mutation subsystem** (CC-5) — meaningful new platform work, with
   real operational risk that requires guardrails-first design. The only
   piece in this document that's a real product-shaped investment.

**Phase 0** delivers customer value without any platform work. **Phase 1**
ships two clean wins (UC-1, UC-2) in a few weeks. **Phase 2** unlocks the
group reasoning that two of the four use cases depend on. **Phase 3** is the
big one — the auto-quarantine loop — and should be approached deliberately
with strong guardrails.

None of this is technically blocked. The shapes are clear, the patterns are
established, the gaps are concrete. The recommendation is to start with
Phase 0 today, commit Phase 1 to the next development cycle, scope Phase 2
in parallel, and start design conversations on Phase 3 now so the
architecture and guardrails get the discussion they deserve before
implementation.
