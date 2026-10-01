# Version Roadmap

This file is the single source of truth for what gets built, in what order, and what proves each step is finished.

---

## Versions are not stages

Two numbering schemes exist in this project and they **deliberately do not correspond**. Confusing them is the most likely source of misunderstanding six months from now, so the distinction is stated first.

**Architecture stages** describe *what the system does*. They come from the design in `docs/Project-Report.md`:

| Stage | Name |
|---|---|
| Stage 1 | Input and Submission |
| Stage 2 | Static Triage |
| Stage 3 | Detonation Orchestrator |
| Stage 4 | Analysis Environment |
| Stage 5 | Data Collection and Normalisation |
| Stage 6 | Analysis Engine |
| Stage 7 | AI Reasoning and Report Generation |
| Stage 8 | Output and Interaction |

**Development versions** describe *what has been built*: v0, v1, v2, and so on.

So **v5** means "Stage 1 is implemented and verified." **Stage 5** means "Data Collection and Normalisation." Different concepts, unrelated numbers.

---

## Method

**Each version is a coherent block** — storage, or lifecycle, or access control. That keeps related work together and gives every version a clear identity.

**Inside a version, work runs as a vertical slice** — cutting through routes, services, domain and tests together, ending runnable.

Two rules hold throughout:

1. **Every version ends green.** No version leaves failing tests for the next one to fix.
2. **Protocols are extracted, not predicted.** `SampleStorage` and `JobQueue` get pulled out of working code once a real caller exists to shape the interface. No abstraction is written before something needs it.

---

## Stage 1 — version summary

| Version | Name | Difficulty | Estimate | What exists at the end | Status |
|---|---|---|---|---|---|
| **v0** | Project Setup | Easy | 0.5 day | Installable package, green test harness, lint and types clean | done |
| **v1** | Walking Skeleton | Easy–Moderate | 1 day | A running API that accepts a file and returns a job you can fetch | done |
| **v2** | Safe Intake | Moderate | 2–3 days | Encrypted, content-addressed, deduplicated storage behind a swappable protocol | done |
| **v3** | Job Lifecycle and Queue | **Hard** | 3–4 days | Workers claim work safely; all five run outcomes locked in | done |
| **v4** | Identification and Access | Moderate | 2–3 days | File type from magic bytes; API keys, scopes, rate limits, audit | done |
| **v5** | Operations and Release | Moderate | 2–3 days | Provenance, safe download, health checks, coverage gate, Docker | done |

Roughly 11–15 days at a steady pace.

**Stage 1 and Stage 2 are both complete** - see the Stage 2 summary below. Every criterion in `ACCEPTANCE.md` through AC-44 is green,
ruff clean, mypy strict clean. What "complete"
does and does not mean — including the unverified Docker artifacts and the
per-process rate limiter — is written out in full at the end of `ACCEPTANCE.md`.

---

## v0 — Project Setup

**Goal:** a repository that installs, tests, lints and type-checks cleanly, with no application behaviour at all.

**Why it comes first:** it proves the Python environment, packaging, pytest, async testing, ruff, mypy, configuration and logging all work *before* any business logic depends on them. Every later version can then assume the tooling is sound.

**Delivers**
- Git repository with `.gitignore`; existing documents moved into `docs/`
- `pyproject.toml` with runtime and dev dependency groups, and tool configuration
- Package skeleton for `app/`, `worker/`, `tests/`
- `app/version.py` — version constants that v5 provenance will read
- `app/config.py` — settings from environment with `UPA_` prefix
- `app/logging.py` — structured JSON logging with request-id correlation
- Test harness and developer scripts
- CI workflow — last item, and non-blocking

**Acceptance:** AC-S1 to AC-S7. See `ACCEPTANCE.md`.

**Explicitly not here:** any API, route, database table or domain logic.

---

## v1 — Walking Skeleton

**Goal:** prove FastAPI, async SQLAlchemy, PostgreSQL, pytest-asyncio and httpx work together, by pushing one file through the thinnest possible end-to-end path.

v1 is meant to be boring:

```
POST /submissions  ->  save file  ->  create Job  ->  202
GET  /jobs/{id}    ->  the job
```

**Delivers**
- Async engine, session factory, session dependency
- One `Job` table: id, created_at, status, original_filename, size_bytes
- `POST /api/v1/submissions`, `GET /api/v1/jobs/{id}`, `GET /healthz`
- Problem-details error handling, request-id middleware
- Integration tests over httpx ASGI transport

**Deliberately naive:** the file is written directly by the route, with no hashing, no encryption and **no storage abstraction**. One local writer, nothing more. v2 replaces it entirely.

**Files are stored under the job id, never the submitted filename.** The filename is a database column and never touches the filesystem, which closes a path-traversal hole for almost no extra code.

**No `storage_path` on the domain model.** Where bytes live is an infrastructure concern. Putting it on `Job` would fight the `SampleStorage` protocol that arrives in v2.

**Acceptance:** AC-01, AC-V1a to AC-V1e.

---

## v2 — Safe Intake

**Goal:** files are stored the way a malware analysis platform must store them.

**Delivers**
- Streaming upload with incremental SHA-256, SHA-1 and MD5, size cap enforced *during* the stream
- `Sample` table keyed by SHA-256; the original filename is metadata only and never a path
- Duplicate detection: identical bytes reuse the sample row and create a new job
- `SampleStorage` protocol extracted from the working local backend
- AES-256-GCM encryption, per-object nonce, stored key id so keys can be rotated
- In-memory backend, plus the contract suite both backends must pass

**Acceptance:** AC-02, AC-03, AC-04, AC-05, AC-21.

**Main risk:** enforcing the size cap *after* the stream instead of during it, which would let an attacker make the service buffer an enormous upload before rejecting it.

---

## v3 — Job Lifecycle and Queue

**Goal:** work can be handed to a worker safely, and the state model the whole project depends on gets locked in.

**Delivers**
- `JobStatus`: queued, claimed, running, finished, cancelled
- `RunOutcome`: completed, timed_out, crashed_on_launch, no_activity_observed, evasion_suspected — **all five, now**
- Centralised transition validation that raises on illegal moves
- First Alembic migration, replacing `create_all`
- `JobQueue` protocol: enqueue, claim, heartbeat, complete, fail
- Atomic claim using `SELECT ... FOR UPDATE SKIP LOCKED` — one code path, no dialect branching
- Lease expiry and a reaper returning abandoned jobs
- Stub worker that claims a job and marks it ready for Stage 2

**Acceptance:** AC-13, AC-14, AC-15, AC-16, AC-22.

**Hardest version in Stage 1.** Concurrency is the reason: AC-15 requires proving two workers cannot claim the same job, which needs a genuine concurrency test rather than a happy-path assertion. A read-then-write claim looks correct and fails under load.

Postgres makes this easier than originally planned. The roadmap once called for a dialect-aware claim with one path for SQLite and another for Postgres; going Postgres-only removes that entirely and leaves `SKIP LOCKED`, which is the right tool for the job.

**Why all five outcomes now:** the project's central contribution is refusing to report "no activity observed" as "clean". Retrofitting these states later means a migration plus auditing every query and dashboard count, and something always gets missed.

---

## v4 — Identification and Access

**Goal:** the system knows what kind of file it received, and only authorised callers can submit.

**Delivers**
- Detector registry, one class per format: PE, ELF, script, OLE/OOXML, archive
- Dispatch on magic bytes; the extension is never trusted; unknown types recorded as `unknown` rather than guessed
- API keys stored hashed, with scopes: `submissions:write`, `jobs:read`, `samples:download`
- Token-bucket rate limiter behind an interface, so Redis can replace it
- Append-only audit trail covering every submission and every auth failure

**Acceptance:** AC-06, AC-07, AC-10, AC-11, AC-12, AC-19.

**Risk to resist:** scope creep into full user management. API keys with scopes are correct for a machine-facing analysis API; user accounts belong to Stage 8.

---

## v5 — Operations and Release

**Goal:** Stage 1 complete and provably finished.

**Delivers**
- Provenance stamp on job creation, returned on read
- Scope-gated download: `application/octet-stream`, attachment only, `nosniff`, never inline
- `/healthz` and `/readyz`, readiness failing correctly when the database is down
- Remaining rejection paths: empty file 422, oversize 413 with nothing persisted
- Race tests for concurrent duplicate submissions and large-upload memory behaviour
- Coverage gate at 90%, ruff clean, mypy strict
- Dockerfile and docker-compose

**Acceptance:** AC-08, AC-09, AC-17, AC-18, AC-20, AC-23, AC-24, AC-25.

**What "Stage 1 complete" means:** the Stage 1 functional and security requirements are implemented and verified. It does **not** mean production ready. The Docker artifacts ship marked **unverified**, because Docker is not installed on the development machine and they have been checked by inspection only.

---

## Stage 2 — version summary

The plan, with the reasoning behind each version and the phases inside it, is
`docs/plans/stage-2-static-triage.md`.

| Version | Name | Difficulty | Estimate | What exists at the end | Status |
|---|---|---|---|---|---|
| **v6** | Triage Skeleton | Moderate | 2-3 days | Reports stored per sample and analyzer version, analyzers run in an isolated child process, worker triages, read API | done |
| **v7** | Structure Analysis | **Hard** | 3-4 days | PE, ELF and Mach-O parsed: sections, entropy, imports, exports, imphash, overlay | done |
| **v8** | Content Extraction | Moderate | 2-3 days | Strings, indicator candidates, resources, archives, OLE and OOXML under caps | done |
| **v9** | Packing and Reputation | Moderate-Hard | 3-4 days | Packing signals, rule pack, Authenticode, allowlist, offline-default reputation | done |
| **v10** | Feature Vector and Profile | Moderate | 2-3 days | Versioned static feature vector, triage signal, detonation profile, re-triage | done |

### v6 — Triage Skeleton

**Goal:** one end-to-end static analysis path that produces a stored, readable report,
with no format-specific parsing in it at all. The v1 lesson applied again: prove the
plumbing before the substance, so a failure has one possible cause rather than two.

**Delivers**
- `StaticReport`, keyed by sample digest and analyzer version, never updated in place
- `Analyzer` protocol and a registry that selects by `FileType`; universal analyzers
  run on everything, including `unknown`
- Two universal analyzers - whole-file byte profile and windowed entropy - both streaming
- An isolation harness: analyzers run in a child process with a timeout and, where the
  platform allows it, an address-space cap. Hangs and crashes become recorded failures
- `TriageService`: reuse an existing report, or decrypt to a working copy, analyse, store,
  and delete the copy
- Worker step, with triage failure deliberately not failing the job
- `triage:read` scope, `GET /samples/{sha256}/triage`, `GET /jobs/{id}/triage`
- Migration `0004`, and the v6 acceptance criteria in `ACCEPTANCE.md`

**The boundary v6 establishes:** Stage 2 describes and does not judge. There is no
verdict field, no score, and no `clean` or `malicious` anywhere in what it produces, and
a test asserts as much. Triage also never finishes a job and never records a
`RunOutcome`, because every one of the five describes an execution and static triage
executes nothing.

### v7 — Structure Analysis

**Goal:** the executable formats are parsed properly, and the parsing cannot take the
system down.

**Delivers**
- A generated test corpus: `tests/corpus.py` builds valid PE, ELF and Mach-O images, and
  corrupts them in one named way at a time
- A normalised structure model, so three formats produce one shape downstream
- `pe_structure` and `pe_symbols`: headers, sections with measured entropy, overlay,
  imports, exports, imphash
- `elf_structure`: sections, segments, interpreter, DT_NEEDED, symbol table
- `macho_structure`: a deliberately shallow in-house reader - header, load commands,
  segments, sections, linked libraries; fat binaries listed rather than described
- A sixteen-file adversarial battery, run in process and under isolation

**The habit this version establishes:** a header field is a claim, not a measurement.
Every size is checked against the file, and where the two disagree the disagreement is
recorded as a fact rather than resolved in favour of either.

**Parser choice:** pefile and pyelftools, both pure Python, because this code is handed
malformed input on purpose and an exception is a recorded failure while a memory-safety
fault is only a contained one.

### v8 — Content Extraction

**Goal:** the readable content of a sample becomes searchable data without ever becoming
executable behaviour.

**Delivers**
- `strings`: ASCII and UTF-16LE runs, streamed, each with the offset it came from
- `indicators`: URL, address, host, email, registry and path candidates, defanged for
  rendering and kept raw for matching against telemetry later
- `pe_resources`: the resource tree, with embedded files recognised by magic bytes
- `archive`: ZIP entries listed from the central directory, under entry-count, expansion
  ratio and total-size limits; a bomb is refused before anything is decompressed
- `ole_structure`: compound file streams, macro detection, and VBA source recovered by an
  in-house implementation of the documented compression algorithm
- `ooxml_document`: parts, macros, external relationships, remote templates and DDE fields

**The rule this version establishes:** sample-derived text is data. It is never used as a
path, never interpolated into a command, never executed, and never rendered as a live
link. Stage 7 will hand this text to a language model, and the rule has to already be true
by then rather than being added when it becomes urgent.

**What it does not do:** no deobfuscation, no archive recursion, and no containers other
than ZIP. Each is deferred with a reason rather than half-built.

### v9 — Packing and Reputation

**Goal:** the two questions that change how a sample must be detonated, answered without
either of them turning into a verdict.

**Delivers**
- `packing_signals`: named signals - high-entropy sections, import poverty, non-standard
  section names, writable executable sections, entry-point placement, large overlays -
  each with the numbers behind it, and an ordinal indication from a versioned rule set
- `rule_matches`: a versioned pack of literal text and hex patterns, evaluated over a
  bounded window, with the pack version recorded on every report
- `code_signing`: the Authenticode certificate table, its certificates, and an explicit
  record of the two things that were *not* verified
- `reputation`: a `ReputationSource` protocol, a local allowlist requiring provenance on
  every entry, and a network gate that refuses by construction

**The discipline this version establishes:** the closer a signal gets to a conclusion,
the more explicitly it has to stay a description. Packing is how a file was built.
A signature says who signed it. An allowlist entry says who recorded it and when. None of
the three says anything about what the file does, and no field name in this version
implies otherwise.

### v10 — Feature Vector and Profile

**Goal:** Stage 2 emits the two artifacts the rest of the system consumes, and Stage 2 is
provably finished.

**Delivers**
- `StaticFeatureVector`: a fixed, named, versioned projection of a report - the interface
  Stage 6 concatenates with dynamic features - validated by construction so a malformed
  vector cannot exist
- Triage signal: an ordinal scheduling priority (`routine` to `priority`) with the features
  that raised or lowered it recorded beside it. A signature or allowlist entry lowers it but
  a clamp holds the floor, so nothing ever buys a skip
- `DetonationProfile`: execution method, arguments, privilege and a timeout multiplier for
  Stage 3, with the evidence that chose each field
- Re-triage: `POST /api/v1/samples/{sha256}/triage`, gated on the new `triage:write` scope,
  re-runs under the current analyzer version and keeps the prior report rather than
  overwriting it
- A backfill script that re-triages every sample not at the current analyzer version
- The v10 acceptance criteria, coverage gate held, ruff and mypy strict clean

**The boundary this version defends:** a feature is an input, a priority is a decision, and
a verdict is neither. The vector measures, the signal orders a queue, and no field name or
value in either is `clean`, `malicious` or a score. The derived artifacts are computed from
the immutable report on read rather than stored, so they cannot drift from what they
summarise.

---

## Stage 3 — version summary

The plan, with the reasoning behind each version and its phases, is
`docs/plans/stage-3-detonation.md`. Live-VM work was pulled forward from its original
"last" position; the constraint that follows — no hypervisor on the dev machine — is handled
as v5 handled Docker: a testable-now core behind a provider protocol, and a real backend that
ships marked unverified.

| Version | Name | Difficulty | Estimate | What exists at the end | Status |
|---|---|---|---|---|---|
| **v11** | Detonation lifecycle | Moderate | 2-3 days | `RunRecord`, a `SandboxProvider` protocol, a fake provider, and a service that acquires-clean → applies the profile → runs → destroys, with destroy guaranteed | done |
| **v12** | Scheduling and outcomes | **Hard** | 3-4 days | A detonation worker on the existing queue; timeout enforcement; each run one `RunOutcome`; silence recorded honestly | done |
| **v12b** | Differential Evasion Probe | **Hard** | 3-4 days | On silence, a bounded one-knob-at-a-time re-detonation campaign — the novelty's first half | done |
| **v12c** | Evasion signal | Easy-Moderate | 1 day | The campaign's readable output: an ordinal evasion indication and a trigger profile of what the sample reacted to | done |
| **v13** | Real hypervisor provider | Moderate | 2-3 days | A concrete provider behind the v11 protocol, shipped unverified | pending |

### v11 — Detonation lifecycle

**Goal:** the whole run lifecycle, proven against a fake so no hypervisor is needed yet.

**Delivers**
- `RunRecord`: one detonation of one sample, keyed to the job and denormalised to the sample,
  insert-only. No verdict, no score - just which of the five `RunOutcome` states the run reached
- `SandboxProvider` protocol - `acquire_clean`, `apply_profile`, `run`, `destroy` - extracted
  from the service that calls it, with an in-process `FakeProvider` scriptable to any result
- `DetonationService`: acquire → apply the v10 `DetonationProfile` → run → **destroy on every
  path**, so no run can contaminate the next; a unit test proves the guarantee directly
- `derive_outcome`: the one place a raw observation becomes an outcome, so silence maps to
  `no_activity_observed` - never clean - and is asserted there

**The boundary this version defends:** static triage described a sample; detonation records what
happened when it ran, and still refuses to judge it. A run that saw nothing is an unresolved
result, stored as exactly that.

### v12 — Scheduling and outcomes

**Goal:** the worker runs claimed jobs on the real queue, and the five-state outcome model
becomes real - most importantly, silence is finished honestly.

**Delivers**
- `DetonationWorker`: claims a job on the existing `DatabaseJobQueue` (reusing the v3 lease and
  attempt machinery), detonates the sample, and is the first caller of `complete` - finishing
  the job with the run's `RunOutcome`. The run record and the completion commit together
- The two failures kept apart: a sample outcome (`timed_out`, `crashed_on_launch`,
  `no_activity_observed`, `completed`) finishes the job; the *worker* failing hands it back to
  the queue to be retried, with no outcome invented
- Timeout enforcement: the effective budget is the base timeout times the profile's multiplier,
  and a run over it is `timed_out` - a packed sample's profile buys it more time
- `outcome_counts`: the run-outcome distribution, with every one of the five states a key even
  at zero, so `no_activity_observed` is a counted category rather than a rounding error

**The boundary this version defends:** a job reaches `finished` only through a real run, and a
run that observed nothing finishes it as `no_activity_observed` - never as clean, never as a
job quietly marked done.

### v12b — Differential Evasion Probe

**Goal:** the project's novelty, made concrete. When a run goes silent, measure whether the
silence is a sample hiding - and from what - rather than leaving it a blank that rounds to safe.

**Delivers**
- An `Environment` of evasion knobs - clock, VM tells, fake user, network - and a probe that,
  on `no_activity_observed` only, re-runs the sample flipping **exactly one knob at a time**
  against the silent baseline. Behaviour that appears is attributable to that one change
- `EvasionCampaign`: the per-knob deltas and `woke_under` - the set of knobs that woke the
  sample, which is "what it was checking for" in raw form. Insert-only, keyed to the silent run
- Each child run gets its own clean machine, and the campaign is bounded by a run cap, because a
  one-at-a-time grid multiplies machine time and fires on every silent sample
- Wired into the worker, best-effort and after the job is finished, gated on
  `evasion_probe_enabled`

**The boundary this version defends:** the probe produces a *measurement*, never a verdict, and
it never rewrites the parent run's outcome. A sample that woke under a faked user is still
recorded as having done nothing in a plain sandbox; the campaign says how likely that silence
was a sample hiding, and from what. Calibrating that into an evasion signal is Stage 6 (v22b);
v12b records the evidence it will calibrate.

### v12c — Evasion signal

**Goal:** make the campaign's finding readable - the novelty's output a person can act on -
without over-claiming precision the evidence cannot yet support.

**Delivers**
- `EvasionSignal`: an ordinal indication (`none`/`low`/`medium`/`high`, by how many knobs woke
  the sample) and a **trigger profile** - each knob that woke it, translated into what the sample
  was checking for ("it was waiting for a human at the keyboard")
- Derived from a campaign, so it is a pure function of stored evidence, versioned independently

**The boundary this version defends:** ordinal, never a probability, and descriptive, never a
verdict. "This file was waiting for a human and a network before it would act" is an observation;
benign software that only runs for a real user looks the same, which is exactly why it stays a
description. The calibrated probability - honest against a labelled corpus, with a reliability
curve - is Stage 6 (v22b); this is the honest form until the data to calibrate it exists.

---

## Stage 4 — version summary

The plan is `docs/plans/stage-4-analysis-environment.md`. The real sensors live inside an
analysis VM this machine cannot yet run, so - as with Stage 3 - the schema and logic are built
against a synthetic harness now, and the in-VM agent ships later, unverified. v14 comes ahead of
Stage 3's real hypervisor provider (v13) on purpose: a real VM can observe nothing until the
schema and sensors it emits into exist, so the schema is first.

| Version | Name | Difficulty | Estimate | What exists at the end | Status |
|---|---|---|---|---|---|
| **v14** | Event schema and harness | Moderate | 2-3 days | The versioned, validated event schema across all five sensors, and a synthetic harness that produces it | done |
| **v15** | Simulated internet | Moderate | 2-3 days | Fake DNS/HTTP/TLS responders producing network events | done |
| **v16** | Sensors and evasion knobs | **Hard** | 4-5 days | The DEP knobs made concrete (network + fake_user real; clock/VM-tells recorded for a real provider) and the sensor agent's contract + defensive parser | done (real-VM parts unverified) |

### v14 — Event schema and harness

**Goal:** the interface everything downstream depends on, producible before a real sensor exists.

**Delivers**
- `Event`: a versioned, schema-validated behavioural event - sensor, action, timestamp relative
  to run start, actor, target, sensor-specific details. Frozen, total and descriptive: no
  verdict, no score
- `EventSensor`: the five sensors, named on every event so a gap in one is visible
- A synthetic sensor harness producing schema-valid traces across all sensors, plus an explicit
  empty trace - the honest input behind `no_activity_observed`
- `DetonationResult` carries events, so a run's telemetry has its final shape from the start

**The boundary this version defends:** the event schema records what happened and never what it
means. It is the evidence later stages reason over, and evidence that pre-judges itself is not
evidence.

### v15 — Simulated internet

**Goal:** make a sample's network behaviour visible without a real network - by answering it.

**Delivers**
- `SimulatedInternet`: fake DNS, HTTP and TLS that resolve every name to a sink, accept every
  connection and return plausible responses, so a beacon proceeds and reveals its protocol
- Every interaction recorded as a network event, answered or not - a refused beacon is still
  evidence - so the behaviour is captured either way
- A reachability switch that is the `network` knob the Differential Evasion Probe flips: a sample
  silent until its server answers wakes when this is made reachable

**The boundary this version defends:** answering a request describes what the sample did; whether
that is harmful is Stage 6's question. No packet leaves the host - every answer points at a sink
it never routes to.

### v16 — Sensors and evasion knobs

**Goal:** the DEP knobs become a concrete environment, and the untrusted sensor agent's output is
parsed safely.

**Delivers**
- `EnvironmentSpec`: a knob set turned into definite settings that a run records in words.
  `network` drives the v15 simulated internet and `fake_user` drives a fixed input script - both
  real and tested; `clock` and `vm_tells` are recorded for a real provider to enforce in the guest
- The sensor agent's output contract (one JSON event per line, shared schema) and a **defensive
  parser**: the agent runs beside the malware, so its output is hostile input - malformed lines
  are counted and skipped, a flood is capped and marked truncated, and the collector never crashes

**The boundary this version defends:** the agent's output crosses a trust boundary out of the
untrusted guest and is treated as hostile input, not trusted telemetry. The environment describes
the conditions a run was given and forms no opinion about the sample.

**Unverified here:** the real guest agent that hooks a live OS, and the actual enforcement of the
`clock` and `vm_tells` knobs, both need a running VM - the swap-in extensions of the contracts
built and tested here.

---

## Stage 5 — version summary

The plan is `docs/plans/stage-5-data-collection.md`. This stage turns the several event sources a
run produces into one clean stream, and - in v18 - stores it so analysis can be replayed over
history without a VM. Replay is the property that decouples expensive detonation from cheap,
repeatable analysis.

| Version | Name | Difficulty | Estimate | What exists at the end | Status |
|---|---|---|---|---|---|
| **v17** | Normalisation | Moderate | 2-3 days | Many event sources merged into one ordered, deduplicated, bounded stream, with what that cost recorded | done |
| **v18** | Telemetry store and replay | **Hard** | 3-4 days | A durable store of normalised traces, and replay over recorded runs without a VM | done |

### v17 — Normalisation

**Goal:** turn the several event sources a run produces into the single clean stream every later
stage reads.

**Delivers**
- `normalise_events`: merge the sensor agent, the simulated internet and the run's own events into
  one deterministic timeline, ordered independently of which source reported first
- Exact-duplicate collapse with the count kept - two sensors reporting one event is one event
- A volume bound, with the number dropped recorded and the trace marked truncated

**The boundary this version defends:** normalisation adds order and removes duplicates; it adds no
opinion, and never hides what it collapsed or capped.

### v18 — Telemetry store and replay

**Goal:** retain a run's normalised events so analysis can be re-run over history without a VM -
the decoupling of expensive detonation from cheap, repeatable analysis.

**Delivers**
- `TelemetryTrace`: a run's normalised stream, stored insert-only and keyed to the run, with the
  dedup and drop counts so a replay knows if the stream was collapsed or capped
- A detonation stores its trace as it records the run, so telemetry is retained by default
- Replay: `replay_run` and `replay_sample` hand a stored run's events to any analysis function -
  no provider, no machine - with a behaviour summary as the example analysis; the real ones are
  Stage 6

**The boundary this version defends:** a trace is written once and read back faithfully. Replay
reads exactly what a live analysis would have, and knows if the stream was truncated.

---

## Stage 6 — version summary

The plan, with the reasoning behind each version, is `docs/plans/stage-6-analysis-engine.md`.
Stage 6 is the analysis engine: the first and only place in the project permitted to reach a
verdict. Every stage before it is descriptive on purpose; here that rule is lifted, confined to
`app.analysis`, and made safe by a single discipline - a verdict is a conclusion with its evidence
attached, or it cannot be represented.

| Version | Name | Difficulty | Estimate | What exists at the end | Status |
|---|---|---|---|---|---|
| **v19** | Analysis skeleton and dynamic features | Moderate | 2-3 days | A dynamic feature vector, an `AnalysisReport` stored per run and analysis version, the analysis seam wired through replay, and one rule-based finding - the first evidence-linked verdict | done |
| **v20** | Behaviour representation | **Hard** | 3-4 days | The behaviour graph, the action sequence, and a vector embedding to a similarity index | done |
| **v21** | Detection layers | **Hard** | 4-5 days | Four detection layers combined into a verdict and confidence, each layer's contribution recorded | pending |
| **v22** | Threat interpretation | Moderate | 2-3 days | MITRE ATT&CK mapping with evidence links, the risk score and confidence, the Stage 6 read API in full | pending |
| **v22b** | Calibrated evasion signal | Moderate | 2-3 days | v12b's `woke_under` evidence turned into a calibrated evasion number - the novelty's final piece | pending |

### v19 — Analysis skeleton and dynamic features

**Goal:** one analysis path that runs over a stored run and produces a stored, readable report,
with no detection cleverness in it. The v6 and v14 lesson a third time: prove the report, the seam
and the storage before any layer that could be wrong for a second reason.

**Delivers**
- `DynamicFeatureVector` (`app/analysis/features.py`): a versioned, total, descriptive projection
  of a run's events - per-sensor counts, process fan-out, distinct files written, distinct hosts
  contacted, span. The behavioural counterpart to the static feature vector, under the same three
  contract properties. A silent run is the all-zero vector, not a missing one
- `AnalysisReport`, `Finding`, `EvidenceRef`, `Verdict` (`app/analysis/report.py`): the report is
  keyed by run and analysis version, insert-only. A `Finding` cannot be built without evidence, and
  an `EvidenceRef` names an event by its index into the run's normalised stream or a static-feature
  field - it never copies content, so evidence cannot drift from what it cites
- `analyse` and `analysis_for` (`app/analysis/engine.py`): the analysis function, shaped to drop
  into the replay seam so `replay_run(session, run_id, analysis_for(...))` produces a full report
  from a stored run - AC-62 made concrete by a real analysis. One rule, mass-file-write, exercises
  the path; the verdict it earns is deliberately low
- Storage, migration `0008`, the `analysis:read` scope, and `GET /api/v1/runs/{run_id}/analysis`

**The boundary this version establishes:** the report is a conclusion *plus its evidence*, the
verdict lives in one package, and a run that observed nothing yields `INCONCLUSIVE` - never a clean
verdict inferred from absence. Everything after v19 adds detection power inside a frame that already
refuses an unsupported claim.

### v20 — Behaviour representation

**Goal:** the three views the detection layers will read, built from the one event stream, with no
detection in them at all. The same split v19 made between the report and the rule, one level up:
a representation is wrong for one reason, and a layer reading it is wrong for another.

**Delivers**
- `BehaviourGraph` (`app/analysis/graph.py`): processes, files, registry keys and hosts as nodes;
  every observed interaction as an edge, aggregated per source, target and action, so a loop
  rewriting one file is one edge with a thousand observations. Every edge carries the indices of
  the events that drew it. Node identity is kind-prefixed and a process is identified by pid *and*
  image name, because either alone merges two processes that are not one
- `ActionSequence` (`app/analysis/sequence.py`): the run as an ordered word - one `sensor/action`
  token per event, position equal to event index - with bigram and trigram counts and a repetition
  ratio. The token vocabulary is deliberately closed: nothing from `target` or `details` enters it
- `BehaviourEmbedding` (`app/analysis/embedding.py`): a versioned, fixed-width, unit-length vector
  built by feature hashing over the other two views and the dynamic vector. BLAKE2b rather than
  Python's `hash`, because the latter is randomised per process and an index written today must
  match a vector built next month
- `SimilarityIndex` and `InMemorySimilarityIndex` (`app/analysis/similarity.py`): the protocol the
  v21 similarity layer codes against, and the one backend that exists. Offline, exact, and keyed to
  an embedding version it refuses to mix
- Report, storage and read: `graph_summary`, `sequence_summary` and the embedding on
  `AnalysisReport`, migration `0009`, and all three on the read schema. `ANALYSIS_VERSION` is `2`
- AC-69 to AC-73 in `ACCEPTANCE.md`, and the AC-41 vocabulary check extended to the three views

**What is stored, and what is not.** The graph and the sequence are stored as *summaries* - counts,
widths, the common n-grams - while the embedding is stored whole. The asymmetry is the point: both
views are exactly rebuildable from the retained events, so storing them per report would copy
thousands of sample-derived paths and hosts into the database for no gain, while an embedding is
sixty-four floats that the similarity index is keyed to and that a later build would recompute
differently. A null column means the engine did not build the view; an empty summary means the run
produced nothing, and the schema keeps those apart.

**The discipline this version establishes:** a representation describes. These three live inside
`app.analysis`, the one package allowed to judge, which makes them the likeliest place for a
judgement to leak in disguised as a description - a node kind called `suspicious_process`, an edge
weight called `threat`. AC-73 scans them for the same vocabulary AC-41 scans the descriptive stages
for, so the one package with permission to conclude still only concludes in its verdict.

**Nothing reaches the network, again.** The default index is in-memory and local, for the reason v9
refused reputation lookups: a hosted vector database would mean shipping behavioural profiles of
samples to a third party, which discloses that this system holds them.

---

## Beyond Stage 1

```
v0  ->  repository and tooling
v1  ->  working API
v2  ->  secure storage
v3  ->  job state and queue
v4  ->  file identification and auth
v5  ->  Stage 1 complete
         |
    review architecture
         |
Stage 2  ->  static triage
Stage 5  ->  canonical telemetry
Stage 6  ->  analysis
Stage 7  ->  evidence explanation
         |
v1.0  ->  first complete offline system
         |
Stage 3/4  ->  real VM and detonation
```

Live VM work comes **last**, after the event schema has settled and the pipeline already works on recorded traces. Stages 3 and 4 are the most expensive parts of the project and the most likely to consume unplanned time; everything before them can be built and demonstrated using public datasets and purpose-written harmless test programs.

---

## A boundary worth protecting

**Stage 1 knows nothing about malware analysis.** It accepts bytes, stores them safely, identifies the container format, and hands off a job. It performs no analysis and forms no opinion about the file. Everything malware-specific begins in Stage 2.

If Stage 1 code ever starts reasoning about whether something is malicious, a boundary has leaked.
