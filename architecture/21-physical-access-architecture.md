# SECTION 21 — PHYSICAL ACCESS ARCHITECTURE

> Physical access is authorization with consequences in the physical world. It uses the same Principal, Authority, Policy, Decision and Evidence models as digital access, adds a **spatial model**, **offline-capable edge enforcement**, and is bounded by the **Law of Life Safety** (LAW 13).

---

## 21.1 Spatial Model

### 21.1.1 Hierarchy

```
Portfolio (owner org)
 └── Site / Campus                (jurisdictions, life-safety profile, operator)
      └── Building                (occupancy max, emergency plan)
           └── Floor              (level, egress routes)
                └── Zone          (security level L0–L5, occupancy, anti-passback, muster point)
                     ├── Zone (nested; security level ≥ parent unless declared)
                     └── Room / Area / Cage / Rack / Locker bank
Portals connect zones: Portal{from_zone → to_zone, type, egress_mode, fail_mode, locks, readers}
```

### 21.1.2 Zone Security Levels (default profile)

| Level | Name | Typical Spaces | Minimum Requirements |
|---|---|---|---|
| L0 | Public | Lobby, public areas | None (may be monitored) |
| L1 | Controlled | General office | Valid credential; schedule |
| L2 | Restricted | Departmental areas | Credential + role; schedule; anti-passback optional |
| L3 | Secure | Labs, finance, IT closets | Credential with holder binding + device integrity fresh ≤ 7d; trust ≥ T3 |
| L4 | High Security | Data halls, pharmacy, evidence rooms | Multi-factor at portal (credential + biometric/PIN); trust ≥ T4; anti-passback; occupancy logging |
| L5 | Critical | Vaults, control rooms, cryptographic ceremony rooms | Two-person rule; escort for non-members; AAL3-equivalent; mantrap; real-time PDP (no offline grant) |

### 21.1.3 Spatial Graph

The Spatial Registry maintains containment (`PART_OF`), adjacency via portals (`CONNECTS`), egress routes (`EGRESS_PATH` to assembly points), and portal hardware (`INSTALLED_AT`). Graph queries: `path(zoneA, zoneB)`, `egress_paths(zone)`, `portals_in(scope)`, `reachable_zones(credential)`.

## 21.2 Buildings, Floors, Rooms — Data & Governance

| Object | Governance Owner | Key Policies Bound |
|---|---|---|
| Site | Facilities/security director (Root of Authority: property owner → operator via contract) | Life-safety profile; site threat-level policy; visitor policy |
| Building | Building manager | Building hours; emergency plan |
| Floor | Floor/tenant admin (multi-tenant buildings: floor leased to tenant org → delegated authority) | Tenant access policy |
| Zone | Zone owner | Zone access policy; occupancy; anti-passback |
| Room | Room owner / booking system | Booking-derived access; schedules |

**Multi-tenant buildings:** the property owner is the Root of Authority for the site; leases (Contracts) delegate authority over floors/zones to tenant organizations, which then grant access to their members. Common areas remain under the operator. This is a direct application of AUT chains + CTR.

## 21.3 Doors (Portals) and Locks

### 21.3.1 Portal Types

| Type | Characteristics |
|---|---|
| DOOR | Standard leaf door; electric strike/maglock/smart lock |
| GATE / BARRIER | Vehicle/pedestrian gates |
| TURNSTILE / SPEEDGATE | One-person throughput; tailgating resistance |
| MANTRAP / INTERLOCK | Two doors; one opens at a time; for L4–L5 |
| ELEVATOR_FLOOR | Floor-selection authorization |
| LOCKER / SAFE / CABINET | Small-scale portals (parcel lockers, key cabinets) |

### 21.3.2 Lock & Controller Architecture

```
                 Regional PDP (online)                 Spatial/Key Registries
                       ▲   │ signed bundles, key lists, status deltas
                       │   ▼
               ┌─────────────────────┐
               │  Site Controller /  │  edge PDP; evidence buffer; time source; threat-level state
               │  Gateway            │
               └──┬──────────┬───────┘
         local bus│          │ local radio mesh
          ┌───────▼──┐   ┌───▼────────┐
          │ Door Ctrl│   │ Smart Lock │  (battery, offline-capable, secure element, edge PDP-lite)
          │ + Reader │   │ + Reader   │
          └────┬─────┘   └────┬───────┘
               │ NFC/BLE/UWB/card/biometric
           Holder device / card / biometric
```

| Lock Class | Decision Location | Offline Window | Notes |
|---|---|---|---|
| Online wired | Site controller (with regional PDP check for L5) | N/A (always connected) | Real-time policy; full context |
| Networked wireless | Lock edge PDP-lite + controller sync | ≤ 1 h–24 h (by zone level) | Key list & revocation deltas pushed |
| Offline standalone | Lock verifies credential-carried authorization (capability token) | Credential `not_after` (≤ 24 h for L2+, shorter for L3+) | Revocation by expiry + deny-list refreshed via periodic sync or credential write-back |

### 21.3.3 Fail Modes and Life Safety

| Portal Role | Fail Mode Requirement |
|---|---|
| On egress route | FAIL_SAFE for egress (unlocks / mechanical free egress) per life-safety profile |
| Perimeter non-egress | FAIL_SECURE permitted (with mechanical egress hardware) |
| L5 vault | FAIL_SECURE (no egress function by design; occupants have separate egress provisions) |

Life-Safety Profiles are jurisdiction-specific registry entries derived from the building/fire code in force. The architecture does not encode any single code; it requires a profile per site and blocks activation of any policy that conflicts with it (§14.6.3).

## 21.4 Zones — Occupancy, Anti-Passback, Muster

| Function | Design |
|---|---|
| Occupancy tracking | Entry/exit events per zone → `OccupancyState`; threshold events; privacy: aggregated counts for analytics, identity-level only for safety/muster with retention ≤ 24 h unless incident |
| Anti-passback | Hard (deny re-entry without exit) or soft (allow + alert); timed reset; per-zone configuration |
| Muster | On evacuation, last-known zone per person → muster list; check-in at assembly points via readers/mobile; unaccounted list to responders |
| Two-person rule | Obligation `TWO_PERSON{role, window 30s}` — both credentials within window; both evidenced and linked |
| Escort | Obligation `ESCORT_REQUIRED{escort_role}` — visitor credential valid only when an escort credential is presented at the same portal within the window |

## 21.5 Access Policies

Physical policies use CPL with physical attributes. Seed policy patterns:

| Pattern | Rule Sketch |
|---|---|
| Role-in-zone | `has_role(subject, "Member", scope=resource.zone)` |
| Schedule | `time_in_schedule(context.time, resource.zone.schedule)` — holiday calendars from JUR |
| Booking-derived | `related(subject, "BOOKED", resource.room, 1) and now within booking.window ± grace` |
| Lease-derived (multi-tenant) | `related(subject, "MEMBER_OF", org) and related(org, "LEASES", resource.floor)` |
| Trust gate | `trust_level("PHYSICAL_ENTRY_L" + zone.level) >= T(zone.level − 1)` |
| Device integrity | `attested("device_integrity", max_age = P7D)` for mobile credentials in L3+ |
| Training prerequisite | `subject.attr("training.lab_safety.valid_until") > context.time` |
| Health & safety | `subject.attr("ppe_certified") == true` for hazardous zones |
| Occupancy | `zone.occupancy < zone.occupancy_max` (except emergency responders) |
| Visitor | `visit.state in [CHECKED_IN, ON_SITE] and zone in visit.zones_allowed` + ESCORT obligation |
| Robot entry | `subject.type in PRN.AUT.ROB and mission.zones contains resource.zone` (§16.11) |

## 21.6 Emergency Policies

### 21.6.1 Threat-Level Overlays

| Mode | Ingress | Egress | Special |
|---|---|---|---|
| NORMAL | Standard policies | Free | — |
| ELEVATED | Standard + trust gates raised one level; visitors require escort everywhere | Free | Increased evidence detail |
| HIGH | Only members of zone; no new visitor check-ins | Free | Security notified on all denies |
| LOCKDOWN | Denied except EMERGENCY_RESPONDER role & security staff | **Free on code-required egress routes** (lockdown controls ingress and interior movement, never blocks required egress) | Notifications; responder keys activated |
| EVACUATION | Denied (except responders) | All egress portals unlocked | Muster active; elevators per profile |
| SHELTER_IN_PLACE | Restricted | Free | Occupancy reporting |

### 21.6.2 Emergency Authority

- Declaration requires EMERGENCY authority for the scope: security operations center, site emergency coordinator, or integrated alarm systems registered as **system principals** with emergency authority (e.g., a fire alarm panel triggers EVACUATION automatically).
- Propagation via the P0 lane; controllers acknowledge; non-acknowledging controllers raise alarms.
- ALL_CLEAR requires a second authorized principal (SoD) unless the life-safety profile states otherwise.
- First-responder access: pre-provisioned responder credentials (responder agency as federated issuer) active only in emergency modes, fully evidenced.

### 21.6.3 Degraded Operations

| Failure | Behavior |
|---|---|
| Regional PDP unreachable | Site controller edge PDP continues with bundle; L5 portals deny ingress (egress unaffected) |
| Controller unreachable | Locks use local offline authorization; evidence buffered |
| Power loss | Per fail mode; battery locks continue; egress always free |
| Clock drift | Locks reject credentials if trusted time unavailable beyond tolerance, except egress |

## 21.7 Digital Keys

### 21.7.1 Key Model

A Digital Key (§06.7.4) is a holder-bound cryptographic credential encoding (or referencing) an authorization `target(s) × permissions × constraints × validity`, issued under an AuthorityGrant.

| Key Type | Holder | Typical Constraints |
|---|---|---|
| Workforce key | Employee device wallet | Role-derived zones; schedule; revoked on leaver |
| Resident key | Resident devices | Unit + common areas |
| Guest key | Visitor/guest device | Time window; specific portals; max uses; escort obligation |
| Service key | Contractor/technician | Time window; specific rooms; ticket-bound; owner notification |
| Delivery key | Courier (human or robot) | Single-use; locker/lobby only; window |
| Shared key | Recipient of owner share | ⊆ owner key; owner-defined limits |
| Emergency responder key | Responder agency members | Active only in emergency modes |

### 21.7.2 Key Protocol (abstract)

```
Issuance:
  Issuer(grant) → DKY: create key K{key_id, target_set, perms, constraints, not_before, not_after,
                                   holder_pubkey (from holder device, attested if L3+), parent_key_id?}
  DKY signs K with the site key-issuing key → delivers to holder wallet
  DKY → controllers: key list delta (key_id, holder_pubkey digest, constraints)   [online/networked locks]

Presentation (proximity):
  Lock → Holder: challenge{nonce, portal_id, lock_time, lock_seq}
  Holder: (optional local user verification) → response{key_id, sig_holder(challenge ∥ key_id), K (offline locks)}
  Lock: verify sig_issuer(K) or key-list entry; verify sig_holder; check constraints, threat mode,
        anti-passback, status freshness; (L5: forward to regional PDP)
  Lock: actuate or deny; append evidence to local chain {prev_hash, event, sig_lock}

Sharing (attenuation):
  Owner → DKY: share(K_parent, recipient, perms' ⊆ perms, constraints' ⊇ constraints, window' ⊆ window)
  DKY verifies attenuation & sharing allowance → issues K_child{parent_key_id = K_parent}
  Revocation of K_parent ⇒ all descendants revoked
```

Relay-attack mitigations for high-security portals: distance bounding via secure ranging where hardware supports it; tight challenge windows; mandatory local user verification for L4+.

### 21.7.3 Credential Technology Neutrality

Physical credential formats (mobile wallet keys, smart cards, NFC tags, biometric templates, PIN) are adapters (`RGY-PROTO` category PHYSICAL_ACCESS). Legacy card technologies are supported in a **restricted tier** with compensating controls (risk scoring, migration campaigns), because many lack cryptographic cloning resistance.

## 21.8 Visitor Management

See WF-PAC-VISIT (§16.13). Additional design points:
- Identity assurance proportional to zone level (L1: name + host; L3+: verified ID document or VC).
- Watchlist screening only where a lawful basis exists and site policy requires it.
- Visitor data minimized and deleted after retention (default 90 days).
- Host accountability: the host is the accountable party for visitor actions during the visit.

## 21.9 Physical Access Evidence

Every unlock, deny, forced-open, held-open, emergency mode change and key lifecycle change is evidence. Offline locks keep a local hash-chained log signed by the lock's secure element; uploads are verified for chain continuity, and a detected gap raises an integrity alert.

## 21.10 Integration with Digital Trust

| Integration | Effect |
|---|---|
| Physical presence → digital risk | Badge-in location becomes a context signal (impossible presence: remote login from abroad while badged in on site) |
| Digital compromise → physical | Account suspension revokes digital keys within the revocation SLA |
| Device integrity → physical | Mobile credential validity gated on device posture for L3+ |
| Visitor → network | Visitor check-in can provision a time-boxed guest network identity |
| Robots & drones | Robots are principals for PAC decisions; delivery robots receive delivery keys |
