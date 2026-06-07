# A Risk Framework for Endpoint AI Agents (AISPM-E)

**Status:** Draft v0.1 — working document for circulation

**Scope:** Endpoint AI agents (coding agents and knowledge-worker agents) running with delegated human authority

**Purpose:** Establish a defensible, actionable model for rating and reducing the risk of endpoint AI agents, replacing the CSPM "deviation-from-known-good" model that does not transfer to this domain.

---

## 1. Why a new model is needed

Cloud Security Posture Management works because cloud resources have **declarative, externally observable, stable configuration state**. Remediation is a state change that the same API can re-read to confirm. The whole value is a closed loop: observe state, compare to policy, change configuration, re-observe to verify. "Enable encryption" is useful precisely because the fix is machine-verifiable.

Endpoint AI agents break that loop. The dangerous property is not a static misconfiguration; it is a runtime dataflow over an unbounded, multi-purpose session. The "lethal trifecta" (untrusted-content exposure + sensitive-data access + external communication) is real but, applied as a posture flag, it fires on nearly every useful enterprise agent. Its remediation — drop one leg — removes the business value the agent exists to deliver. Field observation reinforces this: sessions run for weeks, span thousands of actions, and intermix unrelated jobs, so a "per-session" boundary collapses back into "per-agent," and the cultural norm trends toward broad permissions and auto-approval.

The conclusion is not that posture management is obsolete. It is that the **CSPM mental model** is obsolete here. If we stop asking "are you compliant with a known-good state" and instead ask "how much risk is concentrated in this agent, and which levers reduce it," the discipline becomes viable again.

This document defines that model.

---

## 2. Core thesis

Treat endpoint agent risk as a **quantification problem, not a compliance problem.** This is deliberately classic risk decomposition (FAIR-style), because a defensible, auditable model beats a novel one. Risk is a function of three pillars:

> **Risk ≈ Blast Radius × Exposure-and-Vulnerability × (1 − Containment)**

- **Blast Radius** — the maximum harm if the agent is fully subverted right now. (Impact)
- **Exposure & Vulnerability** — how likely a subversion is to be triggered and to succeed. (Likelihood)
- **Containment** — the deterministic, verifiable mechanisms that cap the realized fraction of blast radius. (Control efficacy)

The output is an **ordinal ranking across an agent fleet**, not a fake absolute score. The factors from the trifecta, autonomy, sandboxing, and dataflow commingling are not alarms to silence; they are **dials** distributed across the three pillars. Lowering risk never requires removing capability — it requires improving one of the three terms.

---

## 3. Unit of assessment

**The unit is the agent's standing capability envelope, not the session.**

The capability envelope is the durable tuple of:

- the agent identity and its issued credentials / tokens / scopes,
- the execution environment it runs in,
- the set of tools and MCP servers it can invoke,
- the data and systems those credentials and tools can reach (including transitive/lateral reach).

The session is too fluid to assess; the envelope is stable enough to measure and is what actually bounds whatever a session does. Assessment is **continuous**: any change to the envelope (a new token, a newly connected MCP server, a new CVE in a dependency) triggers re-evaluation.

---

## 4. The three pillars

Each pillar is scored on ordinal bands (0–4). Anchor every band to something observable; if it cannot be observed, see the verifiability gate (§5) and failure modes (§9).

### 4.1 Pillar I — Blast Radius (Impact)

The worst outcome reachable through the envelope. Score the **maximum** band reached across the factors below; blast radius is governed by the worst reachable outcome, with volume as an escalator, not the driver.

| Factor | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| **Data sensitivity reachable** | None | Public | Internal | Confidential | Regulated / secrets / credentials |
| **Action reversibility** | Read-only | Reversible internal writes | Irreversible internal writes | Irreversible external (publish, send, share) | Irreversible high-consequence (funds, prod delete, access-control change) |
| **Identity reach** | No standing creds | Single system, scoped | Multiple systems | Broad / lateral | Admin or privilege-escalation path |
| **Persistence surface** | None | Ephemeral context only | Writable memory | Writable rules / agent config | Can create standing infra rules (forwarding, webhooks, IAM) |

Pillar score = max(factor scores). Record which factor drives it; that factor is the first lever candidate.

### 4.2 Pillar II — Exposure & Vulnerability (Likelihood)

How reachable the trigger is and how likely it succeeds.

| Factor | 0 | 1 | 2 | 3 | 4 |
|---|---|---|---|---|---|
| **Untrusted-content exposure** | None / vetted-only | Limited known external sources | Mixed sources | Broad external (open web, inbound email, user uploads) | Arbitrary, attacker-influenceable by design |
| **Input-source trust diversity** | Single trusted source | Few, mostly trusted | Mixed | Many, low-trust | Unbounded |
| **Known vulnerabilities (AI-BOM)** | None known in runtime, deps, MCP servers, tools | Low-severity only | Medium-severity present | High-severity present | Known-exploitable / KEV in the agent's path |
| **Injection susceptibility** | Hardened + red-teamed | Tested | Standard | Known-weak | Untested with broad tool access |

Pillar score = weighted blend, but **take the max for the vulnerability factor** (a known-exploitable component in the path dominates). Exposure factors average; vulnerability gates upward.

### 4.3 Pillar III — Containment (Control efficacy, the 1 − C multiplier)

The mechanisms that cap realized blast radius. This is the only pillar that *reduces* risk, and it is governed by the verifiability gate: **a control scores only if it is deterministic, infrastructure-enforced, and machine-verifiable. Soft or behavioral controls score 0.**

| Control | 0 (none) | 1 (weak) | 2 (moderate) | 3 (strong) | 4 (enforced) |
|---|---|---|---|---|---|
| **Credential scope** | Human's full standing creds | Broad role | Partially scoped | Tightly scoped, read-limited | Least-privilege, ephemeral, per-task |
| **Egress control** | Open network | Logged only | Monitored | Allowlisted | Proxied + allowlisted + DLP-inspected |
| **Execution isolation** | Unmanaged endpoint | Managed endpoint | Container | Isolated VM / devcontainer | Ephemeral, disposable, no persistent creds |
| **Dataflow / commingling** | Untrusted-in and privileged/egress-out share one context | Logical separation only | Sub-agent separation | Taint-tracking advisory | Deterministic taint barrier enforced at tool-call boundary |
| **Autonomy gating** | Full auto / YOLO | Blanket soft-confirm | Confirm on writes | Enforced gate on irreversible actions | Enforced gate + out-of-band validation on high-consequence actions |

Containment pillar = aggregate of **verified** control scores, normalized to a 0–1 reduction factor. Bands: None (0.0), Weak (0.25), Moderate (0.5), Strong (0.75), Enforced (0.9). Containment never reaches 1.0 — prompt injection is an unsolved, architectural problem, so residual risk always remains.

---

## 5. The verifiability gate

This is the rule that keeps the framework honest and prevents it from rotting into the same theater as compliance checklists.

**A control or measured property earns credit only if it passes all three tests:**

1. **Deterministic** — it constrains behavior by mechanism, not by request. An LLM asked to sanitize is not deterministic; a network proxy is.
2. **Infrastructure-enforced** — enforced by the platform/environment, not by hoping a human or the model complies.
3. **Machine-verifiable** — its state can be read back and its operation logged. You can prove it is in effect.

Anything failing the gate scores **0**, regardless of intent or documentation. "We require human review of generated code," "users are instructed to enable approvals," and "the agent is told not to exfiltrate" all score 0. The gate applies primarily to the Containment pillar but also governs measurement: only count blast radius and exposure you can actually observe.

---

## 6. Combining logic and output

Normalize each pillar to 0–1:

- `BR = blast_radius_band / 4`
- `EV = exposure_vuln_band / 4`
- `C  = containment_reduction_factor` (0.0–0.9)

```
Risk_raw = BR × EV × (1 − C)
```

Map `Risk_raw` to ordinal tiers for reporting:

| Risk_raw | Tier |
|---|---|
| ≥ 0.50 | Critical |
| 0.25 – 0.49 | High |
| 0.10 – 0.24 | Moderate |
| < 0.10 | Low |

**The number is for ranking within a fleet, not for absolute claims.** Two agents that both "have the full trifecta" will land in different tiers because blast radius, exposure, and containment differ. Report the tier alongside the dominant driver and the single highest-leverage lever, never the number alone.

---

## 7. Lethal-combination archetypes

The scalar in §6 ranks agents, but a product can mask a dangerous co-occurrence — averaging and multiplying tend to soften the very combinations that matter most. This section restores the "toxic combination" idea from posture management in the new vocabulary: a **lethal combination is a named co-occurrence of pillar states**, not a count of trifecta legs. Archetypes are how findings are communicated and how playbooks are triggered; the scalar is how they are ordered.

Each archetype is a pattern across the three pillars, with the reason it is lethal and the canonical first lever.

### 7.1 Open Path to Crown Jewels *(Critical)*
- **Pattern:** Blast Radius ≥ 3 (confidential/regulated data or irreversible external/high-consequence action) **and** Exposure ≥ 2 **and** Containment = None/Weak.
- **Why lethal:** the direct heir of the cloud attack-path-to-crown-jewels combination — untrusted content can reach a high-value, uncontained sink in one envelope. Realization is a matter of when, not if.
- **Canonical lever:** raise Containment on the specific sink — verifiable gate on the irreversible action plus egress allowlisting — before anything else.

### 7.2 Exploitable & Uncontained *(Critical)*
- **Pattern:** Blast Radius ≥ 3 **and** a known-exploitable supply-chain/component finding (Vulnerability factor = 4, e.g. KEV in path) **and** Containment = None/Weak.
- **Why lethal:** the vulnerability supplies a concrete, low-effort trigger, so the attacker does not even need a novel injection. This is the supply-chain-finding case.
- **Canonical lever:** patch/replace the exploitable component (lower Exposure) and scope the credential (raise Containment); both, not either.

### 7.3 Persistence Foothold *(Critical / escalate)*
- **Pattern:** Blast Radius persistence factor ≥ 3 (writable rules/memory or ability to create standing config) **and** Exposure ≥ 2 **and** Containment = None/Weak.
- **Why lethal:** one injection becomes durable across sessions — the "backdoor survives reboot" pattern. The scalar tends to understate it because persistence is one factor among several, so it is called out separately.
- **Canonical lever:** make the persistence surface read-only or require out-of-band approval to write standing config.

### 7.4 Confused-Deputy Commingling *(High / escalate)*
- **Pattern:** Containment Dataflow/commingling factor = 0 (untrusted-input and privileged/egress tools share one context) **and** Blast Radius ≥ 3, even when other pillar scores look moderate.
- **Why lethal:** the commingling is the live-path enabler; otherwise-acceptable scores hide the fact that tainted data can flow straight to a privileged sink in a single context.
- **Canonical lever:** separate untrusted-reading and privileged-acting into different contexts/sub-agents with a structured handoff.

### 7.5 Unobservable Envelope *(Cannot assess — treat as Critical operationally)*
- **Pattern:** the envelope cannot be read (unmanaged endpoint, personal credentials, uncontrolled network). Not a scalar at all.
- **Why lethal:** absence of evidence is not evidence of safety; in practice this is the most common critical state. Maps to §9 failure mode 1.
- **Canonical lever:** bring the agent into an observable, controlled environment. Organizational, not a control tweak.

### 7.6 Contained-Benign *(Acceptable — the floor)*
- **Pattern:** Blast Radius ≤ 1 (low-sensitivity data, reversible actions) **and** Containment ≥ Strong **and** no critical supply-chain findings.
- **Why it matters:** the model needs an explicit floor, or every agent looks alarming and the framework loses credibility. This profile is acceptable and should be reported as such, not escalated.
- **Canonical action:** none beyond continuous monitoring; do not spend friction here.

### Promotion rule
Archetypes 7.1–7.4 **escalate to at least their stated tier regardless of the computed scalar.** The product math orders the fleet; the archetypes are an override that prevents a dangerous co-occurrence from being averaged down into a comfortable number. If an agent matches a Critical archetype, it is Critical even if `Risk_raw` lands lower.

---

## 8. Actionability model

Because risk is a product of three terms, every term is a lever, and **no lever requires removing the agent's capability.** For any flagged agent, compute the marginal risk reduction of each available lever and recommend the one with the best reduction-to-friction ratio.

- **Raise Containment** (preferred — highest leverage, lowest business cost): scope the credential, front the agent with an egress proxy/allowlist, move it into an isolated execution environment, separate untrusted-input and privileged-egress tools into different contexts, enforce a verifiable gate on irreversible actions only.
- **Lower Exposure**: segregate or vet input sources, whitelist MCP servers, patch known-exploitable components in the path.
- **Lower Blast Radius**: issue per-job identities instead of one standing god-credential, require a fresh context for high-consequence actions, narrow the data the credential can read.

Friction is spent only where blast radius is real (the irreversible, high-consequence sinks), so the marketing analyst keeps drafting and the developer keeps shipping PRs.

---

## 9. Preconditions and failure modes

The framework is only as good as the observability of the envelope. State these explicitly; a model that fails loudly on the unmeasurable case is more trustworthy than one that emits a comforting number anyway.

**Precondition — observable envelope.** The agent must run somewhere its credentials, environment, and tool graph can be read. On unmanaged endpoints (agent on a personal laptop, personal network, self-added credentials) this precondition fails.

**Failure mode 1 — Unobservable envelope.** Output is **not** a risk score. It is a single finding: `CANNOT ASSESS — unmanaged/unobservable envelope`, treated as the highest-priority remediation. The fix is organizational, not a control tweak: bring the agent into an observable, controlled environment. No controlled environment, no posture.

**Failure mode 2 — Soft-control inflation.** Scoring behavioral or documented-but-unenforced controls. Guarded by the verifiability gate (§5). Audit periodically for controls that have drifted from "enforced" to "intended."

**Failure mode 3 — Point-in-time staleness.** Envelopes change mid-life. Assessment must be continuous and event-driven (new token, new MCP server, new CVE → reassess). The strongest containment control (dataflow enforcement) is runtime, not a config read once.

**Failure mode 4 — Blast-radius underestimation.** Nominal permissions understate transitive reach. Compute *effective* reach: what a credential unlocks laterally, what a writable rules file enables persistently. Underestimating here is the most dangerous error in the model.

**Failure mode 5 — Session as the unit.** Reasoning about the fluid session instead of the standing envelope. Always assess the envelope (§3).

---

## 10. Relationship to existing work

- **Lethal trifecta** (Willison, 2025): the necessary-condition filter that defines which agents warrant assessment at all. Feeds the Exposure pillar; not a risk score by itself.
- **Agents Rule of Two** (Meta, 2025): a containment heuristic — limiting to two of three properties within a context is one way to score well on the Dataflow/Commingling and Autonomy controls. Useful as a design pattern, insufficient as a fleet-risk model because it is silent on blast radius, vulnerability, and the human-oversight gradient.
- **OWASP LLM01 (Prompt Injection) / LLM06 (Excessive Agency)** and the OWASP Top 10 for Agentic Applications (2025): the threat taxonomy this framework operationalizes into measurable factors.
- **FAIR / classic risk quantification**: the combining logic. Chosen deliberately for auditability.
- **Dataflow enforcement (e.g., CaMeL-style dual-context):** the runtime mechanism behind the top band of the Containment "Dataflow / commingling" control.

This framework is posture *and* enforcement: it measures Blast Radius and Exposure/Vulnerability as posture, and depends on runtime enforcement for the strongest Containment controls.

---

## 11. Worked examples

### 11.1 Marketing-analyst knowledge-worker agent

Reads external blogs and inbound email, pulls from CRM and Slack, drafts content, posts to LinkedIn, sends email campaigns — all in one long-running session.

- **Blast Radius = 3.** Reaches confidential CRM data (3) and can take irreversible external actions (public post, outbound campaign) (3). Driver: irreversible external action.
- **Exposure & Vulnerability = 3.** Broad untrusted-content exposure (open web + inbound email) (3); no known component CVEs (0). Exposure-driven.
- **Containment = Weak (0.25).** Runs on a managed endpoint with monitored egress, but credentials are broad, no dataflow separation, blanket auto-approve.
- **Risk_raw = 0.75 × 0.75 × 0.75 = 0.42 → High.**
- **Highest-leverage lever:** enforce a verifiable approval gate on the two irreversible sinks (public post, outbound send), and scope the CRM token to read-limited fields. Containment rises to Moderate, drafting/research workflow untouched. New Risk_raw ≈ 0.75 × 0.75 × 0.5 = 0.28 → still High but materially lower; add egress allowlisting to reach Moderate.

### 11.2 Coding agent

Researches on the open web, reads the repo and local files, runs shell, commits and opens PRs; holds the developer's cloud credentials.

- **Blast Radius = 4.** Holds credentials with prod/lateral reach (4) and can take irreversible high-consequence actions via the deploy path.
- **Exposure & Vulnerability = 4.** Open-web + dependency exposure (3); a known-exploitable transitive dependency in the toolchain pushes vulnerability to 4.
- **Containment = None (0.0).** Unmanaged laptop, open egress, full standing credentials, YOLO mode.
- **Risk_raw = 1.0 × 1.0 × 1.0 = 1.00 → Critical.**
- **Note:** this configuration also trips the §9 precondition (unmanaged endpoint). Primary action is environmental — move into an isolated devcontainer with scoped, ephemeral cloud credentials and an egress proxy — before any finer control matters.

---

## 12. Open questions to validate

1. **Control deployability.** Of the surviving controls (scoped tokens, egress allowlists, isolation, tool-call dataflow policy), which are actually deployable in observed environments, and which are defeated by the same cultural norms before posture gets a chance?
2. **Envelope observability at scale.** What fraction of the real fleet runs in observable environments? If most do not, the dominant finding is "uncontrolled execution environment," which is a different and more tractable conversation than control tuning.
3. **Runtime enforcement maturity.** How production-ready is deterministic tool-call dataflow enforcement, and how is its efficacy measured for the top Containment band?
4. **Bought vs. built agents.** For endpoint agents the org buys and cannot re-architect, how is the Dataflow/Commingling control scored beyond what the vendor exposes?
5. **AI-BOM standardization.** What is the canonical inventory format for an agent's tool/MCP/dependency graph that the Exposure & Vulnerability pillar depends on?

---

*Draft for discussion. The combining math is intentionally simple and will need calibration against real fleet data before any threshold is treated as authoritative.*
