# SECTION 23 — AI AGENT ARCHITECTURE

> AI agents are principals that act with initiative. The architecture separates **who the agent is** (identity), **what it is allowed to do and on whose behalf** (authority via mandates), **how much it can be relied upon** (trust), **who answers for it** (liability), and **what it did** (auditability) — and it enforces all of this **outside** the agent's own reasoning, at the tool gateway, so a manipulated agent cannot talk its way past its bounds.

---

## 23.1 Agent Identity

### 23.1.1 Identity Model

```
AgentClass  (what kind of agent: developer, capabilities, max autonomy, allowed model families, evals, liability profile)
   │ 1..*
   ▼
AgentInstance (a deployed agent: own Principal UID, deployer, model binding, autonomy profile, kill path)
   │ 0..*                         │ 0..*
   ▼                              ▼
Mandates (from principals)     Sub-agent instances (parent_agent_ref)
   │
   ▼
AgentRuns (episodes of work, each with an evidence chain)
```

| Element | Identity Content | Credential |
|---|---|---|
| AgentClass | developer org, version, declared capabilities, certification refs | Class signing (developer) + certification VCs |
| AgentInstance | instance UID, class ref, deployer ref, model digest binding, runtime attestation | Agent Identity Certificate (≤ 30 days; extensions: class, model digest, deployer, autonomy ceiling) |
| Mandate | delegator, purpose, limits | Mandate credential (signed by AUT on delegator's behalf; holder-bound to agent key) |
| Run | run id, goal digest, mandate ref | Run-scoped transaction tokens (minutes) |

### 23.1.2 Model Binding

An agent's identity is bound to the **model and configuration** it runs:
`model_binding = {model_id, model_digest (weights/package or provider attestation), provider_ref, system_configuration_digest, tool_manifest_digest}`.
Any change → `CONFIGURED` state → re-attestation → mandate re-validation (§07.24). This prevents silent capability changes under an unchanged identity.

When the model is provider-hosted and weights are not inspectable, the binding uses the provider's signed model version attestation; trust dimension D-PRV reflects the attestation strength.

### 23.1.3 Agent Assurance Levels (GAL)

| GAL | Criteria |
|---|---|
| GAL0 | Unregistered agent (treated as anonymous automation: bot-defense applies) |
| GAL1 | Registered class & instance; deployer accountable |
| GAL2 | GAL1 + model binding attested + tool manifest declared |
| GAL3 | GAL2 + class certified (safety evals, red-team) + runtime attestation |
| GAL4 | GAL3 + continuous behavioral monitoring with bounded drift + independent audit |

External relying parties can require a minimum GAL by verifying the Agent Identity Certificate and certification VCs.

## 23.2 Agent Authority

### 23.2.1 Sources of Authority

| Source | Pattern | Example |
|---|---|---|
| User mandate | Human principal delegates bounded authority | Personal assistant books travel within $800 |
| Organizational assignment | Org grants a role to an enterprise agent | Support agent can read tickets & issue refunds ≤ $50 |
| Parent agent | Orchestrator delegates sub-mandate | Research orchestrator spawns a summarizer with read-only access |
| Service authority | Agent acts as a service with its own role | Monitoring agent restarts failed jobs in staging |

### 23.2.2 Effective Authority Formula

```
EffAuth(agent, action, resource, t) =
      Mandate_scope(agent)                         -- what was delegated
    ∩ EffAuth(principal_of_record, …, t)           -- re-evaluated at decision time (delegator may have lost authority)
    ∩ ToolGrant(agent, tool)                       -- tool-level permission
    ∩ AutonomyProfile(agent)                       -- side-effect classes allowed, step/spend limits
    ∩ AgentClass.max_capabilities                  -- class ceiling
    ∩ Tenant AGENT_AUTONOMY policies               -- organizational limits
    ∩ Ceilings on scope                            -- authority ceilings
```

### 23.2.3 Autonomy Levels and Required Controls

| Level | Behavior | Mandatory Controls |
|---|---|---|
| L0 Tool | Executes explicit instructions only | Standard authorization |
| L1 Suggest | Proposes actions; human executes | No side-effect tools granted |
| L2 Act-with-approval | Each side-effecting action approved | Checkpoint on every non-READ_ONLY action |
| L3 Act-within-bounds | Acts within mandate limits; notifies | Checkpoint on IRREVERSIBLE/FINANCIAL above limits; spend caps; step caps; behavioral monitoring |
| L4 Autonomous | Acts; audited after | GAL ≥ 3; Agent Governance Board approval for class; continuous monitoring; tight mandate scope; incident playbooks; insurance/liability profile |
| L5 Self-directed (sets own goals) | — | **Prohibited by default** (constitutional); admission requires constitutional amendment-level review |

### 23.2.4 Side-Effect Classes and Default Rules

| Class | Default Rule |
|---|---|
| READ_ONLY | Permit within mandate data scopes; purpose & consent checks apply |
| REVERSIBLE | Permit at L3+; log |
| IRREVERSIBLE | Checkpoint unless mandate pre-authorizes with explicit limits |
| FINANCIAL | Spend limits; checkpoint above per-transaction threshold; velocity limits |
| EXTERNAL_COMMUNICATION | Recipient allow-lists or checkpoint; content may require disclosure that sender is an AI agent where law requires |
| PHYSICAL | Treated as robot/device command (§22.4) with safety obligations; L4 prohibited unless mission-authorized |
| CREDENTIAL/AUTHORITY | Agents may not create grants for themselves; may not escalate; delegation only as attenuated sub-mandate |

### 23.2.5 Tool Gateway (the agent PEP)

```
        ┌──────────────────────────── Agent Runtime ────────────────────────────┐
        │  reasoning loop  →  tool call intent {tool, args}                     │
        └───────────────────────────────┬───────────────────────────────────────┘
                                        │ (agent key-bound token + run context)
                                        ▼
┌───────────────────────────── TOOL GATEWAY (PEP) ─────────────────────────────────────┐
│ 1 authenticate agent instance (cert + PoP) ; verify run token & mandate credential    │
│ 2 map tool call → registered action + resource; extract policy-visible args           │
│ 3 argument validation against tool schema & mandate predicates                        │
│ 4 DECIDE (PDP): subject chain, mandate, tool grant, trust, risk(F-AGT-*), consent      │
│ 5 PERMIT → execute via tool adapter with constraints (amount caps, recipient lists)    │
│   DEFER  → checkpoint to principal (notification), hold; timeout → DENY               │
│   DENY   → structured refusal to agent (no policy internals)                          │
│ 6 append step to AgentRun evidence chain {decision_ref, args_digest, result_digest}   │
│ 7 meter spend/steps; stream telemetry to behavioral monitor                           │
└───────────────────────────────────────────────────────────────────────────────────────┘
```

Key property: **authorization is independent of the agent's reasoning.** Content the agent ingests (documents, web pages, emails) can attempt prompt injection, but it cannot change mandates, tool grants, policies, or checkpoints — those live outside the agent.

### 23.2.6 Agent-to-Agent Interactions

- Cross-organization agent calls: the calling agent presents its Agent Identity Certificate + mandate credential (selective disclosure of mandate scope); the receiving party's PDP evaluates against its own policies and the presented GAL.
- Delegation across agents uses attenuated sub-mandates; chains are bounded (default max depth 3 for agents).
- Agent marketplaces: third-party agent classes require certification and tenant admission before instantiation.

## 23.3 Agent Trust

Agent trust is computed for the **agent itself**, never inherited from its principal (§11.7).

| Dimension | Agent-Specific Signals |
|---|---|
| D-PRV Provenance | Model attestation strength; class certification; tool manifest integrity |
| D-CPT Competence | Safety & capability evaluation scores per task category; certification body results |
| D-BEH Behavioral consistency | Tool-call sequence model; argument distribution; goal-drift metrics; refusal/override patterns |
| D-REP Reputation | Checkpoint rejection rate; incidents; user reports; disputes on agent actions |
| D-HIS Historical reliability | Runs completed without incident; tenure of model binding |
| D-CMP Compliance | Policy violation attempts (denials of out-of-mandate actions); data-handling violations |

Trust thresholds by autonomy purpose: `AGENT_AUTONOMY_L3` requires ≥ T3; `L4` requires ≥ T4 with confidence ≥ 0.65. Falling below triggers automatic autonomy reduction (RESTRICTED state) rather than outright termination, unless risk is R4.

**Drift detection:** baseline behavior per (class, deployment); metrics: tool distribution divergence, novel tool sequences, argument outliers, spend velocity, data-scope expansion attempts, injection classifier hits. Drift ⇒ `ai_agent.drift.detected` ⇒ trust negative signal + autonomy reduction + human review task.

## 23.4 Agent Governance

| Governance Object | Owner | Controls |
|---|---|---|
| AgentClass admission | Agent Governance Board (platform & tenant) | Capability declaration review, eval evidence, red-team results, max autonomy, liability profile |
| Tool registration | Tool owner + security | Side-effect class, data classes, schemas, abuse cases |
| Tool grants | Tenant admin / resource owner | Least privilege; time-boxed |
| Mandates | Principal (human) | Plain-language review; step-up; periodic re-confirmation |
| AGENT_AUTONOMY policies | Tenant policy board | Checkpoint rules, spend limits, allowed side-effects |
| Kill path tests | Deployer | Verified every 90 days (continuous control test) |
| Incident management | Deployer + platform | Playbooks: restrict, kill, revoke mandates, notify principals, evidence capture |
| Model changes | Deployer | Re-attestation; regression evals; autonomy re-approval if capabilities change |

Policy invariants (constitutional/platform layers):
1. Agents cannot grant themselves authority, approve their own checkpoints, or modify their own policies/mandates.
2. Agents cannot hold approver roles in SoD-governed workflows where the beneficiary is their principal-of-record or themselves.
3. Every agent action records both `actor` (agent) and `on_behalf_of` (principal-of-record).
4. Kill/override channels are mandatory permits (LAW 14) and cannot be blocked by any policy.
5. Disclosure obligations: where jurisdictions require that people be informed they are interacting with an AI system, communication tools carry an obligation `AI_DISCLOSURE`.

## 23.5 Agent Liability

| Liability Profile | Primary Liable Party | Typical Context |
|---|---|---|
| PRINCIPAL_LIABLE | Principal-of-record | Personal assistant acting strictly within user mandate |
| DEPLOYER_LIABLE | Deploying organization | Enterprise agents serving customers |
| OPERATOR_LIABLE | Operator running the agent infrastructure | Managed agent services |
| SHARED | Allocation defined by contract | Marketplace agents (developer + deployer + principal) |
| INSURED | Insurer per policy | High-autonomy deployments |

Architecture support for liability (not adjudication):
- **Attribution:** every action attributable to (agent instance, model binding, mandate, principal, deployer) at the time of action.
- **Mandate proof:** signed mandate credentials prove what was authorized; out-of-mandate attempts are recorded as denials.
- **Checkpoint proof:** human approvals are signed and evidenced.
- **Contract linkage:** LiabilityProfile references Contracts (CTR) among developer, deployer, operator, principal; governing law via JUR.
- **Limits as risk transfer:** spend caps and checkpoint thresholds are recorded and can be aligned to insurance terms.

## 23.6 Agent Auditability

### 23.6.1 AgentRun Evidence Chain

```
Run R:
  E0  run.started      {trigger, mandate_ref, goal_digest, model_binding_digest, autonomy_level}
  E1  tool.decision    {step 1, tool, action, args_digest, decision_ref, outcome}
  E2  tool.result      {step 1, result_digest, side_effect_ref}
  E3  checkpoint       {step 2, requested, approver_ref, approval_sig, outcome}
  ...
  En  run.completed    {spend_total, steps, outcome}
  Each Ei: {prev_hash, hash, signed by tool gateway workload key}; chain anchored into EVD segment seal
```

### 23.6.2 What Is (and Is Not) Recorded

| Recorded | Not recorded by default (privacy & cost) |
|---|---|
| Decisions, tool calls (action, digests, policy-visible args), results digests, checkpoints, spend, model binding, mandate refs | Full prompts and model outputs (optional per tenant policy, classified and retention-bounded; required in some regulated profiles) |

Digests allow later verification of content held by the deployer without the platform storing it.

### 23.6.3 Replay & Investigation

- Decision replay (§13.11) reproduces authorization outcomes for each step.
- Investigation views: run timeline, mandate at time of action, trust/risk at each step, sub-agent tree, human interventions.
- Regulator/auditor packages: signed exports of runs, mandates, policies, and class certifications.

## 23.7 Reference Scenarios

| Scenario | Key Mechanisms |
|---|---|
| Consumer shopping agent buys groceries weekly | User mandate (merchant set, $150/week, recurring); FINANCIAL checkpoint above $150; household entitlements; consent receipt |
| Enterprise support agent issues refunds | Org assignment role; refund ≤ $50 auto; > $50 DEFER to human supervisor; SoD: agent can't approve its own escalations |
| DevOps agent deploys to production | JIT elevation for agent requires human approval; change ticket attribute; deploy action IRREVERSIBLE → checkpoint; kill path |
| Healthcare scheduling agent | PHI access minimum necessary; purpose = treatment scheduling; no clinical decisions (class capability excludes) |
| Multi-agent research orchestrator | Sub-agents with read-only sub-mandates; depth ≤ 3; spend aggregated at orchestrator mandate |
| Embodied agent (robot) | Agent → robot command path through ROB mission authorization; safety envelope obligations; e-stop independent of agent |
