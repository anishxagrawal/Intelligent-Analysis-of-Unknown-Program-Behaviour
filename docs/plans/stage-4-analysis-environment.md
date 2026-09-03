# Stage 4 — Analysis Environment: plan

Status: v14, v15 and v16 built and green (real-VM parts unverified); Stage 4 core complete. Stages 1–2 complete; Stage 3 (v11–v12c) built.

This plan continues the method from the earlier stages: each version is a coherent block,
delivered as a vertical slice, ending green; protocols and schemas are versioned from their
first commit.

Ordering note: this is the environment the orchestrator (Stage 3) runs samples in. Its real
sensors live *inside* an analysis VM, which this development machine cannot yet run. So Stage 4
is split the way Stage 3 was: the schema and the logic are built and tested against a synthetic
harness now, and the in-VM agent that produces real telemetry ships later, marked unverified,
where a hypervisor exists. This also resolves why v14 (the event schema) is built ahead of the
real hypervisor provider (Stage 3's v13): a real VM that runs a sample can observe nothing until
the schema and sensors it would emit into exist, so the schema comes first.

---

## 1. What Stage 4 is for

From `docs/Project-Report.md` §8.5, the analysis environment is the isolated VM the sample runs
in, with sensors observing from inside the boundary:

- **Five sensors** — process, system call, network, file system, registry.
- **Simulated internet** — fake DNS/HTTP/TLS so a sample's network behaviour is visible without
  real connectivity.
- **Evasion handling** — sleep-patching, stall detection, simulated user activity, VM-artifact
  masking, and re-detonation under alternative configurations. These are the knobs the
  Differential Evasion Probe (v12b) flips.

Everything downstream reads the events these produce, which is why the event schema is the
system's most important interface.

## 2. Boundaries this stage must protect

**The event schema is the interface, and it is descriptive.** Every sensor produces one shape,
defined at the behavioural level, carrying no judgement. A verdict field on an event would let
the schema pre-judge the evidence Stage 6 is meant to reason over.

**Sample-derived text is data.** Written paths, resolved hosts and registry values inside events
are attacker-influenced; they are stored as data, never used as a path this system opens, never
executed, never rendered as a live link - the same rule static triage established.

**The DEP knobs are the same set the probe already varies.** v16 makes the knobs from v12b real;
their names are fixed now so the two cannot drift.

## 3. Version breakdown

| Version | Name | Difficulty | Estimate | What exists at the end | Status |
|---|---|---|---|---|---|
| **v14** | Event schema and harness | Moderate | 2-3 days | The versioned, validated event schema across all five sensors, and a synthetic harness that produces it | done |
| **v15** | Simulated internet | Moderate | 2-3 days | Fake DNS/HTTP/TLS responders producing network events, testable with a local harness | done |
| **v16** | Sensors and evasion knobs | **Hard** | 4-5 days | The DEP knobs made concrete (network + fake_user real and tested; clock/VM-tells recorded for a real provider to enforce), and the sensor agent's output contract + defensive parser (real guest agent unverified) | done (real-VM parts unverified) |

### v14 — Event schema and harness

**Goal:** the interface everything downstream depends on, and a way to produce it before a real
sensor exists, so Stages 5 and 6 can be built and tested now.

**Delivers**
- `Event`: a versioned, schema-validated behavioural event - sensor, action, timestamp relative
  to run start, actor, target, and sensor-specific details. Frozen and total, like the static
  feature vector, and descriptive: no verdict, no score
- `EventSensor`: the five sensors, named on every event so a gap in one is visible
- A synthetic sensor harness producing schema-valid traces across all sensors, and an explicit
  empty trace - the honest input behind `no_activity_observed`
- `DetonationResult` carries events, so a run's telemetry has its final shape from the start

**The boundary this version defends:** the schema records what happened and never what it means.
It is the evidence later stages reason over, and evidence that pre-judges itself is not evidence.

### v15 — Simulated internet

**Goal:** make a sample's network behaviour visible without a real network, by answering it.

**Delivers**
- `SimulatedInternet`: fake DNS, HTTP and TLS that resolve every name to a sink, accept every
  connection and return plausible responses, so a beacon proceeds and reveals its protocol
- Every interaction recorded as a network `Event`, answered or not - a refused beacon is still
  evidence - so the behaviour is captured either way
- A reachability switch: answering everything, or refusing while still recording the attempt.
  That switch is the `network` knob the Differential Evasion Probe flips

**The boundary this version defends:** answering a request describes what the sample did; whether
that behaviour is harmful is Stage 6's question. Nothing here is a verdict, and no packet leaves
the host - every "answer" points at a sink the host never routes to.

### v16 — Sensors and evasion knobs

**Goal:** the DEP knobs stop being opaque flags and become a concrete environment, and the
untrusted sensor agent's output is parsed safely.

**Delivers**
- `EnvironmentSpec`: a knob set turned into definite settings, with `describe` listing the active
  ones in words for the run record. `network` drives the v15 simulated internet and `fake_user`
  drives a fixed input script - both real and tested; `clock` and `vm_tells` are recorded for a
  real provider to enforce inside the guest (that enforcement ships unverified)
- The sensor agent's **output contract** (one JSON event per line, in the shared schema) and a
  **defensive parser**: the agent runs beside the malware, so its output is hostile input - a
  malformed line is counted and skipped, a flood is capped and marked truncated, and the
  collector never crashes

**The boundary this version defends:** the agent's output crosses a trust boundary out of the
untrusted guest, and is treated as hostile input, not trusted telemetry. And the environment
describes what conditions a run was given; it forms no opinion about the sample.

**Unverified here:** the real guest agent that hooks a live OS to produce events, and the actual
enforcement of the `clock` and `vm_tells` knobs, both need a running VM. They are the swap-in
extensions of the contracts built and tested here.

## 4. Acceptance criteria

Continuing from AC-54.

| ID | Requirement |
|---|---|
| AC-55 | Behavioural events conform to a single versioned, schema-validated event schema, across all five sensors, with no verdict vocabulary |
| AC-56 | The simulated internet answers DNS, HTTP and TLS to make a beacon proceed, and records every interaction as a network event, answered or not |
| AC-57 | Each evasion knob maps to a concrete environment setting; the network knob drives the simulated internet and fake_user drives a fixed input script |
| AC-58 | Sensor-agent output is parsed defensively: malformed lines are counted and skipped, a flood is capped and marked truncated, and collection never crashes on hostile input |

## 5. Open questions to settle before v15

1. **Event volume and sampling.** High-frequency syscalls can swamp a run. Where sampling
   happens - producer or collector - and how it is recorded so a reader knows the trace is
   partial, is a v15/Stage 5 decision.
2. **Where events are stored.** v14 keeps them on the run result in memory; the durable telemetry
   store and replay are Stage 5 (v17/v18). The schema is fixed now so that store is a
   straightforward mapping.
3. **The in-VM agent boundary.** The agent that emits real events runs inside the untrusted VM;
   how it ships events out without trusting them is a v16 security question, deferred with a
   reason rather than guessed at.
