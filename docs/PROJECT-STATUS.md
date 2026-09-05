# Project status

A single, honest picture of what is built, what is verified, and what remains. It
is derived from `VERSIONS.md` (the roadmap and the source of truth for scope),
`ACCEPTANCE.md` (the criteria that define each version as done) and the code as it
stands. Where the two numbering schemes could confuse a reader, the distinction is
restated; where something ships unverified, it is named rather than implied.

_Last updated: v19 (Stage 6 begins). Branch: `claude/v19-start-7e4b9f`, based on
`master` at v18._

---

## 1. The two numbering schemes

They deliberately do not correspond, and confusing them is the most likely source
of misunderstanding.

- **Architecture stages (1–8)** describe *what the system does*, from
  `docs/Project-Report.md`.
- **Development versions (v0, v1, …)** describe *what has been built*.

So "v5" means "Stage 1 is finished"; "Stage 5" means "Data Collection and
Normalisation". Different concepts, unrelated numbers.

---

## 2. Headline

- **Stages 1–5 are complete and were green at each step.** Input and submission,
  static triage, the detonation orchestrator's offline core, the analysis
  environment's offline core, and data collection with replay all exist.
- **Stage 6 (the analysis engine) has just begun.** v19 ships its skeleton: the
  first verdict in the whole project, born under strict evidence discipline.
- **Stages 7–8 have not started.** AI reasoning / report generation, and the
  output dashboard, are future work.
- **The live-VM parts are deliberately last and ship unverified**, because this
  development machine has no hypervisor.

The offline pipeline — everything that can be built and demonstrated on recorded
traces and purpose-written harmless programs — is roughly 60% of the way to v1.0,
the first complete offline system. v1.0 needs Stage 6 finished and Stage 7 built.

---

## 3. Stage-by-stage detail

### Stage 1 — Input and Submission · v0–v5 · complete

A file is accepted over an API, hashed, encrypted, content-addressed, deduplicated,
identified by magic bytes, and queued as a job — behind API keys with scopes, rate
limiting and an append-only audit trail.

| Version | Delivered |
|---|---|
| v0 | Package, tooling, config, structured logging, CI |
| v1 | Walking skeleton: submit a file, get a job, fetch it |
| v2 | Streaming hashed upload, AES-256-GCM encryption, `SampleStorage` protocol, dedup |
| v3 | Job lifecycle, all five run outcomes, `JobQueue`, atomic claim, lease reaper |
| v4 | File-type detection from magic bytes, API keys + scopes, rate limiter, audit |
| v5 | Provenance, scope-gated download, health/readiness, coverage gate, Docker |

Criteria AC-01 … AC-25, all green. **Known limitations (accepted, documented):**
Docker artifacts unverified (never built on this box); rate limiter is per-process;
audit is append-only by convention, not by a database rule; downloads read into
memory.

### Stage 2 — Static Triage · v6–v10 · complete

The sample is described without being run: structure, content, packing signals,
rules, code signing, and a stable feature vector — with a boundary the whole stage
protects, that it *describes and does not judge*.

| Version | Delivered |
|---|---|
| v6 | Triage skeleton: report store, analyzer protocol + registry, child-process isolation |
| v7 | PE / ELF / Mach-O parsed out of process; a header claim is checked against the file |
| v8 | Strings, indicator candidates, resources, safe archive / OLE / OOXML inspection |
| v9 | Packing signals, an internal rule engine, Authenticode facts, allowlist, offline reputation |
| v10 | Versioned static feature vector, triage signal, detonation profile, re-triage |

Criteria AC-26 … AC-44, green. **Boundary held:** no verdict, no score, no
`clean`/`malicious` anywhere in Stage 2 output, asserted by test (AC-41). **Known
limitations:** the Windows memory cap needs a Job Object (timeout is the bound
there); process isolation contains parser *accidents*, not deliberate execution —
that boundary is the VM in Stage 4.

### Stage 3 — Detonation Orchestrator · v11–v12c · core done, v13 pending

Execution is managed: a machine is acquired clean, the profile is applied, the
sample runs, the machine is destroyed on every path, and exactly one of five
outcomes is recorded — with silence recorded honestly as `no_activity_observed`,
never as clean.

| Version | Delivered | State |
|---|---|---|
| v11 | Detonation lifecycle: `RunRecord`, `SandboxProvider` protocol, fake provider, service | done |
| v12 | `DetonationWorker` on the queue, timeout enforcement, outcome counts | done |
| v12b | **Differential Evasion Probe** — on silence, re-run one knob at a time; `woke_under` | done |
| v12c | **Evasion signal** — ordinal indication + trigger profile in plain words | done |
| v13 | Real hypervisor provider behind the v11 protocol | **pending** (needs a hypervisor) |

Criteria AC-45 … AC-54, green against the fake provider. This is where the
project's clearest contribution stops being a data model and becomes a measurement
(see §5).

### Stage 4 — Analysis Environment · v14–v16 · core done, real sensors unverified

The environment a sample runs in, and the sensors that watch it — built against a
synthetic harness now, with the in-VM agent shipping later, unverified.

| Version | Delivered | State |
|---|---|---|
| v14 | **Event schema** — the system's most important interface; versioned, validated, five sensors | done |
| v15 | **Simulated internet** — fake DNS/HTTP/TLS so a beacon proceeds; every interaction an event | done |
| v16 | Evasion knobs made concrete (network + fake_user real; clock/vm_tells recorded); sensor-agent trust boundary | done (real-VM parts unverified) |

Criteria AC-55 … AC-58, green. **Unverified:** the real guest agent and real
sensors — the defensive parser for hostile guest output exists and is tested, but
the producer inside a real VM does not run on this box.

### Stage 5 — Data Collection and Normalisation · v17–v18 · complete

Sensor output becomes one canonical stream, retained so analysis can be replayed
without a VM.

| Version | Delivered |
|---|---|
| v17 | Normalisation: many sources merged into one ordered, deduplicated, bounded stream; collapses and drops counted |
| v18 | Telemetry store + replay: `TelemetryTrace` per run; `replay_run` / `replay_sample` re-analyse recorded runs with no provider |

Criteria AC-59 … AC-62, green. Replay is the decoupling the whole pipeline is built
around: a new rule pack or model runs over every historical run without
re-detonating one.

### Stage 6 — Analysis Engine · v19 done, v20–v22b pending · in progress

Where the pipeline stops describing and starts deciding. **This is the one place in
the project permitted a verdict**, and the discipline that makes the crossing safe
is that a verdict is a conclusion with its evidence attached, or it cannot be
represented.

| Version | Name | State |
|---|---|---|
| **v19** | Analysis skeleton and dynamic features | **done** (unit-green; DB acceptance written, unrun here) |
| v20 | Behaviour representation — graph, sequence, embedding | pending |
| v21 | Detection layers — rules, ML, anomaly, similarity, combined | pending |
| v22 | Threat interpretation — MITRE ATT&CK, risk score, confidence | pending |
| v22b | Calibrated evasion signal — the novelty's final piece | pending |

**What v19 delivered (this session):**

- `DynamicFeatureVector` (`app/analysis/features.py`): a versioned, total,
  descriptive projection of a run's events — per-sensor counts, process fan-out,
  distinct files written, distinct hosts contacted, span. A silent run is the
  all-zero vector, not a missing one.
- `AnalysisReport`, `Finding`, `EvidenceRef`, `Verdict` (`app/analysis/report.py`):
  the report is keyed by run and analysis version and is insert-only. A `Finding`
  cannot be constructed without evidence; an `EvidenceRef` names an event by its
  index into the run's normalised stream (or a static-feature field) and never
  copies content, so evidence cannot drift from what it cites. `VerdictBand` is an
  ordinal `inconclusive < low < elevated < high`; `inconclusive` is the floor and
  the default.
- `analyse` / `analysis_for` (`app/analysis/engine.py`): the analysis function,
  shaped to drop into the v18 replay seam, so a stored run is analysed with no VM.
  One rule ships — mass file write — chosen to be trivial and honest, purely to
  exercise the path. A non-executing run is floored at `inconclusive`.
- Persistence and API: an `AnalysisReport` ORM table, migration `0008`, an
  `analysis:read` scope, and `GET /api/v1/runs/{run_id}/analysis`.

Criteria **AC-63 … AC-68** added. Verified this session: unit tests green (786
passed on this branch), ruff clean, mypy strict clean. The DB-backed acceptance
tests are written against the v18 fixtures and run wherever the Postgres suite runs
— they have not been run on this development box (see §6).

**Two design decisions settled when v19 was built:** the verdict is an ordinal
*band plus a confidence*, not a raw score (a confident number with one heuristic
behind it is the dishonesty the stage exists to avoid); and analysis is
*replay-only* for now, with the automatic worker step deferred to v21.

### Stage 7 — AI Reasoning and Report Generation · not started

Aggregate the evidence behind a verdict, have a language model explain it under
strict constraints (telemetry is data not instruction; every claim cites event
ids; the verdict field is read-only), and generate the final report. v19 was built
so that its structured output already satisfies the citation rule Stage 7 depends
on.

### Stage 8 — Output and Interaction · not started

A dashboard rendering verdict, timeline, behaviour graph and evidence inertly;
export to PDF / JSON / CSV; similarity search; and an analyst verdict control that
feeds a curated labelled dataset. Retraining from that dataset is a deliberate,
reviewed step, never an automatic loop.

---

## 4. What is verified, and how

- **Unit tests** are the verification available on this development machine and are
  green (786 on this branch at v19). They cover the pure logic of every stage.
- **DB-backed tests** (acceptance, integration, contract) need PostgreSQL. The
  earlier stages were green at each step where the database was available; on this
  box the database is currently blocked (see §6), so v19's DB-backed acceptance
  criteria are written and unrun here.
- **Gates:** `ruff check .` clean, `mypy app` strict clean, coverage gate at 90%.

---

## 5. The novelty — measuring silence

The project's clearest contribution is refusing to report "no activity observed" as
"clean", and turning that honest non-answer into a measurement.

- **Built and working:** on a silent run, the Differential Evasion Probe (v12b)
  re-detonates one environmental knob at a time and records `woke_under` — what the
  sample was checking for. v12c turns that into a readable ordinal signal and a
  trigger profile in plain words.
- **The last piece:** calibrating that evidence into a single evasion *number* is
  v22b, in Stage 6, once enough recorded campaigns exist to calibrate against.

---

## 6. Known caveats and blockers

- **No hypervisor on this machine.** Everything that needs a real VM ships
  unverified: v13 (real provider), the real guest sensors and agent, and the
  `clock` / `vm_tells` knobs (recorded for a real provider, not exercised). This is
  by design — the roadmap sequences live-VM work last, after the pipeline already
  works on recorded traces.
- **PostgreSQL is blocked on this box.** DB-backed tests cannot be run here; they
  are verified on WSL. v19's `tests/acceptance/test_v19_criteria.py` is written and
  unrun locally as a result.
- **Docker artifacts (Stage 1) are unverified** — checked by inspection, never
  built.
- **Operational limits carried from Stage 1:** the rate limiter is per-process, the
  audit trail is append-only by convention rather than by a database rule, and
  sample downloads are read into memory.

---

## 7. What needs to be done next

In priority order, toward v1.0 (the first complete offline system):

1. **Commit v19** once the DB-backed acceptance suite is run green on WSL.
2. **v20 — Behaviour representation:** the behaviour graph (processes, files, keys,
   hosts as nodes; interactions as edges), the ordered action sequence, and a
   vector embedding written to a similarity index behind a protocol.
3. **v21 — Detection layers:** rule-based, machine-learning, anomaly and similarity
   layers, each recording its own contribution, combined into one verdict and
   confidence. This is where the experimental methodology (time-based splitting,
   baselines, false-positive rate as the headline) starts to matter.
4. **v22 — Threat interpretation:** MITRE ATT&CK mapping with evidence links, the
   risk score and confidence, and the Stage 6 read API in full.
5. **v22b — Calibrated evasion signal:** the novelty's final piece.
6. **Stage 7 — AI reasoning and report generation**, which consumes Stage 6's
   evidence-linked output. Reaching this completes v1.0.
7. **Stage 8 — Output and interaction:** the dashboard and exports.
8. **Live-VM work, last:** v13 and the real sensors/agent, once a hypervisor is
   available — validating on real detonation what the synthetic harness has been
   standing in for.
