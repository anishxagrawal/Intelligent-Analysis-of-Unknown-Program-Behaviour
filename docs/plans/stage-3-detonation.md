# Stage 3 — Detonation Orchestrator: plan

Status: v11, v12, v12b and v12c built and green; v13 proposed. Stages 1 (v0–v5) and 2 (v6–v10) are complete.

This plan continues the method from `VERSIONS.md` and `docs/plans/stage-2-static-triage.md`:
each version is a coherent block, delivered as a vertical slice, ending green; protocols are
extracted from working code rather than predicted; every threshold is a named constant.

Ordering note: the roadmap in `docs/Project-Report.md` sequences live-VM work last. A
deliberate decision was taken to **pull Stage 3/4 forward** and build the orchestrator next.
The constraint that follows — this development machine has no hypervisor — is handled the way
v5 handled Docker: a testable-now core behind a protocol, and a real backend that ships
**marked unverified**.

---

## 1. What Stage 3 is for

From `docs/Project-Report.md` §8.4, the orchestrator manages execution:

- A scheduler assigns queued jobs to workers under concurrency and retry limits.
- Before every run, the analysis machine is restored to a known-clean snapshot, so no run
  contaminates the next.
- A `DetonationProfile` (produced in v10) sets execution method, arguments, privilege level,
  timeout and — for a DLL — the export to call.
- After the run, the machine is destroyed; artifacts and telemetry are retained.

Output: a **run record** carrying exactly one of the five `RunOutcome` states, the artifacts
index, and a provenance stamp — and, when the outcome is silence, a **Differential Evasion
Probe** campaign (§6). This is where the project's clearest contribution (Gap 1) stops being a
data-model promise and becomes a measured result.

## 2. Boundaries this stage must protect

**Silence is measured, never called clean.** A run that produces no activity is recorded as
`no_activity_observed`, and a test asserts it is never `completed`, never `finished`, never
mapped to anything a downstream reader could treat as safe. This is the whole point of the
stage, and the DEP (§6) is what turns that honest non-answer into a measurement.

**Still no verdict.** Stage 3 records what happened when the sample ran; it does not judge it.
There is no `clean`/`malicious`/score field. The verdict appears for the first time in Stage 6,
which needs the telemetry Stage 3 produces and Stage 5 normalises.

**A machine is used once.** Clean snapshot before, destroy after — enforced on every code path,
so a poisoned machine can never be handed to the next run. Destroy is guaranteed even when the
run raises, times out, or the worker is killed mid-run.

**The profile is a recommendation, not an order.** The orchestrator consumes the v10
`DetonationProfile` but owns the decision and records what it actually ran, so a run is always
explicable against the profile that shaped it.

## 3. Where the orchestration lives, and what it reuses

Stage 3 is mostly assembly of parts that already exist. Reuse, do not rebuild:

- **Queue and claim:** `app/queue/` — `JobQueue` protocol (`base.py`), `DatabaseJobQueue`
  (`database.py`, `SELECT … FOR UPDATE SKIP LOCKED`), the lease `reaper.py`, and the
  attempt/retry limits. A detonation worker claims work exactly as the triage worker does.
- **State model:** `app/domain/enums.py` (`JobStatus`, the five-state `RunOutcome`),
  `app/domain/lifecycle.py::validate_transition`, and `Job.transition_to(target, run_outcome)`
  in `app/domain/models.py` — the illegal-move guard already exists; Stage 3 is its first real
  caller for the running→finished transition.
- **The run's input:** `app/triage/profile.py::DetonationProfile` (v10).
- **Provenance:** `app/version.py` and the v5 provenance stamp, extended with the sandbox
  image/provider version.
- **Worker shape:** `worker/runner.py::TriageWorker` is the template for a `DetonationWorker`.

What is genuinely new: the `SandboxProvider` protocol, its fake and real implementations, the
`RunRecord`, and the DEP.

## 4. The new risk: real execution, and the machine that cannot run here

Stage 2's risk was parsing hostile bytes; Stage 3's is *running* them. Two mitigations shape
the version order.

**A provider protocol with an in-process fake.** All orchestration logic — claim, apply
profile, run, collect, destroy, assign outcome, run the DEP campaign — is written and tested
against a `FakeProvider` that is deterministic and scriptable to emit any outcome. The novel
logic is proven with zero VM cost, and the hypervisor becomes a swap-in behind a protocol that
already has a passing caller (the same discipline that made `SampleStorage` and `JobQueue`
swappable).

**The real hypervisor ships unverified.** v13 implements a concrete provider against a real
hypervisor; it is checked by inspection and run only where a hypervisor exists, exactly as v5's
Docker artifacts were. The fake keeps CI complete and green on this machine.

## 5. Version breakdown

| Version | Name | Difficulty | Estimate | What exists at the end |
|---|---|---|---|---|
| **v11** | Detonation lifecycle | Moderate | 2–3 days | `RunRecord`, `SandboxProvider` protocol, a `FakeProvider`, and a `DetonationService` that acquires-clean → applies the profile → runs → collects → destroys, with destroy guaranteed |
| **v12** | Scheduling and outcomes | **Hard** | 3–4 days | A detonation worker claiming jobs on the existing queue; timeout enforcement; each run assigned exactly one `RunOutcome`; silence recorded as `no_activity_observed` and never as clean |
| **v12b** | Differential Evasion Probe | **Hard** | 3–4 days | On silence, a bounded one-knob-at-a-time re-detonation campaign recording per-knob activity deltas — the novelty's first half, fully testable on the fake |
| **v13** | Real hypervisor provider | Moderate | 2–3 days | A concrete provider (libvirt/QEMU or equivalent) behind the v11 protocol, with snapshot create/restore/destroy — **shipped unverified** |

The measurement half of the DEP — a calibrated evasion signal and a trigger profile — lands in
Stage 6 (v22b), once Stage 4/5 give it real event deltas to calibrate against. See §6.

---

### v11 — Detonation lifecycle and provider protocol

**Goal:** one end-to-end detonation path against a fake machine, with the machine lifecycle and
outcome plumbing proven before any hypervisor or sensor exists. The v1/v6 lesson again: prove
the plumbing before the substance.

**Delivers**
- `RunRecord` model: job, the profile applied, provider name, snapshot id, timings, artifacts
  index, `RunOutcome`, provenance. Keyed to the job, never updated in place. Alembic migration.
- `SandboxProvider` protocol, extracted from the first working caller — `acquire_clean()`,
  `apply_profile(profile)`, `run(timeout)`, `collect_artifacts()`, `destroy()`.
- `FakeProvider`: in-process, deterministic, scriptable to emit any of the five outcomes,
  including no-activity and evasion-suspected. The whole stage is testable through it.
- `DetonationService`: the sequence, with `destroy()` guaranteed on every path (context manager
  / `finally`), so no run contaminates the next.

| Phase | Proves |
|---|---|
| 11.1 | `RunRecord` model + migration; keyed by job, insert-only |
| 11.2 | `SandboxProvider` protocol extracted from a working caller |
| 11.3 | `FakeProvider` scriptable to every outcome; used by every later test |
| 11.4 | `DetonationService` runs the full sequence; destroy proven to run on success, failure, timeout and cancellation |

### v12 — Scheduling, outcome assignment, guardrails

**Goal:** the worker runs claimed jobs on the real queue, and the five-state outcome model
becomes real — most importantly, silence is recorded honestly.

**Delivers**
- `DetonationWorker` claiming queued jobs via `DatabaseJobQueue` (reusing lease + attempt
  limits); `running → finished` through `Job.transition_to`, carrying the `RunOutcome`.
- Timeout enforcement: over-timeout is `timed_out`, a sample that never starts is
  `crashed_on_launch`, and **a run with no observed activity is `no_activity_observed`**.
- The run-outcome distribution query — the Gap-1 headline table — and provenance on every record.

| Phase | Proves |
|---|---|
| 12.1 | Worker claims a job on the existing queue and records a `RunRecord`; concurrency + retry reuse the lease machinery |
| 12.2 | Timeout → `timed_out`; no launch → `crashed_on_launch`; **no activity → `no_activity_observed`, and a test asserts it is never `completed`/`finished`-as-clean** |
| 12.3 | Clean acquired before each run and destroyed after; a poisoned machine is never reused |
| 12.4 | Outcome-distribution query, provenance stamp, coverage gate; acceptance criteria |

### v12b — Differential Evasion Probe (campaign engine)

**Goal:** the novelty's first half. On `no_activity_observed`, isolate *whether* the silence is
a sample hiding, by re-running under changed conditions one variable at a time.

**Delivers**
- `EvasionCampaign` model: the parent silent run, the knob set, per-knob child runs and their
  activity deltas. Keyed to the parent `RunRecord`, insert-only.
- A campaign planner that fires **only** on `no_activity_observed` and enumerates a bounded,
  one-knob-at-a-time grid against the baseline config (knobs declared, capped, provenance-stamped).
- A campaign executor reusing `DetonationService` per child, each on a clean machine.

| Phase | Proves |
|---|---|
| 12b.1 | `EvasionCampaign` model + migration, keyed to the parent run |
| 12b.2 | Planner fires only on silence; bounded one-knob grid against the baseline |
| 12b.3 | Executor reuses the v11 lifecycle per child; each child gets a clean machine |
| 12b.4 | A fake scripted "silent unless fake-user" wakes only under that knob; a truly inert sample stays silent across the grid; cost cap enforced |

### v13 — Real hypervisor provider *(ships unverified)*

| Phase | Proves |
|---|---|
| 13.1 | A concrete `SandboxProvider` against a real hypervisor, behind the v11 protocol |
| 13.2 | Snapshot create/restore/destroy against real base images |
| 13.3 | Marked unverified in `ACCEPTANCE.md` (v5 precedent); the fake keeps CI green |

---

## 6. The Differential Evasion Probe (the novelty)

Stated so it cannot dissolve into "we re-run sometimes". The mechanism spans Stage 3 (campaign),
Stage 4 (the knobs), and Stage 6 (the calibrated output).

1. **Trigger:** a run ends `no_activity_observed`. Only that opens a campaign.
2. **Baseline + knobs:** the environment (Stage 4) exposes independently-controllable knobs —
   clock/sleep, VM tells, fake user I/O, network reachability. The baseline is the config that
   produced silence.
3. **One variable at a time:** each re-run flips exactly one knob (an ablation grid, not
   scattershot), yielding a per-knob activity delta.
4. **Calibrated output (Stage 6, v22b):** the deltas become a calibrated evasion signal —
   honest against a labelled set of known-evasive vs. benign-silent samples — plus a **trigger
   profile**: the set of knobs whose flip induced behaviour *is* "what it was checking for".
5. **Anti-analysis as evidence:** a reaction aimed at our own instrumentation is recorded as
   evidence-linked data, extending v7's static-contradiction habit into the dynamic domain.

**Boundary:** the DEP produces a measurement (an evasion signal, a trigger profile, evidence
links). It is an input to the Stage 6 verdict, never a verdict, and it never rewrites
`no_activity_observed` to clean. Silence stays unresolved; the DEP says how likely it is a
hiding sample and what it hid from.

**Calibration-data and output-shape** are the two decisions to settle before v22b: start with
purpose-written harmless programs that each evade on exactly one knob (controllable and testable
here), and emit an ordinal band plus the trigger list first, upgrading to a calibrated
probability only once the labelled data supports an honest number.

## 7. Acceptance criteria to add

Continuing from AC-44.

| ID | Requirement |
|---|---|
| AC-45 | Every detonation run terminates in exactly one of the five `RunOutcome` states |
| AC-46 | A machine is restored clean before each run and destroyed after; no run reuses a machine |
| AC-47 | A run producing no observed activity is recorded `no_activity_observed`, never `completed` or clean |
| AC-48 | The v10 detonation profile sets the run's execution method, arguments, privilege and timeout |
| AC-49 | Every run record carries a provenance stamp: provider, image/version, profile, timings |
| AC-50 | On `no_activity_observed`, a bounded one-knob-at-a-time DEP campaign runs |
| AC-51 | A knob-gated sample wakes only under its knob; an inert sample stays silent across the grid |
| AC-52 | Each DEP child run gets a clean machine; child runs never contaminate one another |
| AC-53 | The real hypervisor provider satisfies the same protocol as the fake, and ships marked unverified |

## 8. Open questions to settle before v11

1. **Snapshot model.** Full-VM snapshot vs. lighter copy-on-write; deferred to v13, but the
   `SandboxProvider` protocol must not assume either.
2. **Where the knob set is defined.** The DEP knobs (v12b) are toggles the environment (Stage 4)
   will implement; v12b defines them against the fake, and Stage 4 must expose exactly the same
   set independently controllable. Agree the knob names now so they do not drift.
3. **Artifacts store.** Memory dumps and dropped files are large; reuse the v2 encrypted
   `SampleStorage` for them, or a separate artifacts store — decide when v11 has a real caller.
4. **Detonation worker vs. triage worker.** One worker with two steps, or two workers with two
   queues. Two matches Stage 3 scaling independently; combined is simpler now. Defer until v11
   has a working path, as v6 deferred the same question.
