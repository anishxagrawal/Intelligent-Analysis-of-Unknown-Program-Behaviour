# Stage 6 — Analysis Engine: plan

Status: v19 and v20 built and green (unit-verified; DB-backed acceptance written and run wherever
Postgres is available). v21–v22b sketched and revised as each is built. Stages 1 (v0–v5), 2 (v6–v10),
3 (v11–v12c), 4 (v14–v16) and 5 (v17–v18) are complete and green; v13 (real hypervisor) remains
deliberately deferred.

Two open questions from §6 were settled when v19 was built: the verdict is an ordinal **band plus a
confidence** (a raw score with no layer behind it would imply a precision the evidence lacks), and
analysis is **replay-only** for now (the worker step waits until the detection layers make running
it automatically worthwhile).

This plan continues the method from `VERSIONS.md` and the earlier stage plans: each version is a
coherent block, delivered as a vertical slice, ending green; protocols are extracted from working
code rather than predicted; every threshold is a named constant. It opens, as Stages 2, 3 and 4
did, with a **skeleton version that proves the plumbing before the substance** — so that a failure
in v19 has one possible cause, not two.

---

## 1. What Stage 6 is for

From `docs/Project-Report.md` §8.7, the analysis engine is where the pipeline stops describing and
starts deciding:

- **Feature extraction** concatenates the static features from Stage 2 with dynamic features drawn
  from the run: process-tree shape, API/action frequencies, file-operation patterns, network
  features, and behaviour sequences.
- **Behaviour representation** builds three views — a behaviour graph (processes, files, keys and
  hosts as nodes; interactions as edges), a sequence model of ordered actions, and a vector
  embedding written to the index for similarity search.
- **Detection and classification** runs four layers, each covering a different failure mode:
  rule-based checks (known-bad patterns), machine-learning models (known families), anomaly
  detection (novel behaviour), and similarity search (variants of known samples).
- **Threat interpretation** maps behaviour to MITRE ATT&CK techniques with evidence links, and
  computes a risk score and a confidence value.
- **Run-outcome state** is already recorded upstream (the five `RunOutcome` states); Stage 6 reads
  it and never overwrites it.

Output: an **analysis report** per run — a verdict, a confidence, the indicators that drove it,
and, for every claim, the identifiers of the events that support it.

## 2. The boundary that changes here — and the ones that do not

**This is the version where the verdict is born.** Every stage from v0 to v18 has been
deliberately descriptive: Stage 2 "describes and does not judge", the event schema "records what
happened and never what it means", and AC-41 asserts that no output contains verdict vocabulary.
Stage 6 is the single place in the project where that rule is lifted — on purpose, under control,
and nowhere else. The plan's central job is to make that crossing safe rather than silent:

- **A verdict is a conclusion with its evidence attached, or it is a bug.** Every finding, score
  and technique mapping carries the list of event identifiers (and static-feature fields) that
  produced it. A claim with no evidence link cannot be represented — the type does not allow it —
  so "explain this verdict" is answered by construction, and Stage 7's rule that every LLM claim
  cites event ids is already true of the input it is handed.
- **The verdict lives in exactly one type, in one module.** `app.analysis` is the only package
  permitted verdict vocabulary. The AC-41 test that scans Stage 2–5 output for judgment words is
  kept and its scope is stated explicitly, so a leak *back* into a descriptive stage still fails a
  test. Judgment is allowed to exist; it is not allowed to spread.
- **Silence is still not clean.** A `no_activity_observed` run reaching the analysis engine does
  not become `benign`. It carries the evasion evidence from v12b/v12c, and the engine reports the
  honest non-answer plus what the sample was seen reacting to — never a clean verdict inferred from
  absence. Calibrating that evidence into a number is v22b.
- **Telemetry is attacker-controlled data.** Event `target`s and `details` are sample-derived text.
  The engine matches over them, counts them and links to them; it never opens a path, executes a
  string, or renders a live link. The rule Stage 2 and Stage 5 established holds unchanged into the
  stage that finally reasons over the text.
- **The feature vectors are contracts.** The static vector (`app/triage/vector.py`) and the event
  schema (`app/telemetry/event.py`) are versioned interfaces. The new **dynamic** feature vector
  joins them under the same three properties — versioned, total, descriptive — because a model
  trained on one shape must be able to refuse another.

## 3. Where the analysis lives, and what it reuses

Stage 6 is, like Stage 3, mostly assembly of parts that already exist. Reuse, do not rebuild:

- **The replay seam.** `app/telemetry/replay.py` already defines `Analysis = Callable[[list[Event]],
  T]` and hands a stored run's events to any such function with no provider and no machine
  (`replay_run`, `replay_sample`). Stage 6's analyses **are** those functions. A new rule pack or a
  retrained model is applied to history the moment it exists, which is the entire reason the
  telemetry store was built — AC-62 is the promise v19 comes to collect.
- **The event stream.** `app/telemetry/event.py::Event` — sensor, dotted action, relative
  timestamp, actor, target, details — is the one raw shape the engine consumes. Every event already
  carries the identity it will be cited by.
- **The static feature vector.** `app/triage/vector.py::StaticFeatureVector`
  (`FEATURE_VECTOR_VERSION`) is the static half of feature extraction, ready to concatenate.
- **The evasion evidence.** v12b's `EvasionCampaign` and its `woke_under`, and v12c's ordinal
  evasion signal and trigger profile, are the inputs v22b calibrates. v19 records that they exist
  on the report; it does not yet reduce them to a number.
- **Storage and read patterns.** `StaticReport` (per sample and analyzer version, insert-only) is
  the template for `AnalysisReport` (per run and analysis version, insert-only). The scope-gated
  read endpoints and the migration discipline (Alembic, one migration per version) carry over.
- **The state model.** `RunOutcome` is read, never written, by the engine. Analysis does not
  transition a job and does not finish a run; it annotates a completed run with what it means.

## 4. Version breakdown

| Version | Name | Difficulty | Estimate | What exists at the end |
|---|---|---|---|---|
| **v19** | Analysis skeleton and dynamic features | Moderate | 2–3 days | `AnalysisReport` stored per run and analysis version; the dynamic feature vector; the analysis seam wired through replay; a single rule-based finding to exercise the whole path end to end — and the first, quarantined, evidence-linked verdict |
| **v20** | Behaviour representation | **Hard** | 3–4 days | The behaviour graph, the action sequence, and a vector embedding written to a similarity index — built |
| **v21** | Detection layers | **Hard** | 4–5 days | The four detection layers combined into a verdict and a confidence, each layer's contribution recorded separately |
| **v22** | Threat interpretation | Moderate | 2–3 days | MITRE ATT&CK mapping with evidence links; the risk score and confidence value; Stage 6 read API |
| **v22b** | Calibrated evasion signal | Moderate | 2–3 days | v12b's `woke_under` evidence turned into a calibrated evasion number — the novelty's final piece |

Numbers past v19 are a sketch; each is revised from working code before it is built, the same way
every earlier stage was.

---

### v19 — Analysis skeleton and dynamic features

**Goal:** one analysis path that runs over a stored run and produces a stored, readable report,
with no detection cleverness in it at all. The v6 and v14 lesson applied a third time: prove the
report, the seam and the storage before any layer that could be wrong for a second reason.

**Delivers**

- **`DynamicFeatureVector`** (`app/analysis/features.py`): a versioned, total, descriptive
  projection of a run's events — event count, per-sensor counts, per-action-family counts, process
  fan-out, distinct files written, distinct hosts contacted, and the run's span. Same three
  contract properties as the static vector, and a `DYNAMIC_FEATURE_VECTOR_VERSION` bumped on any
  meaning change.
- **`AnalysisReport`** (`app/analysis/report.py` + a `StaticReport`-shaped table): keyed by run id
  and analysis version, insert-only, never updated in place. Carries the dynamic vector, the
  findings, and — introduced here and quarantined here — a `verdict` and a `confidence`, each with
  its evidence.
- **`Finding`** and **`EvidenceRef`**: a finding names what was matched and carries the event
  identifiers (and any static-feature fields) that support it. A finding with no evidence is
  unrepresentable.
- **The analysis function** (`app/analysis/engine.py::analyse`): `analyse(events,
  static_features) -> AnalysisReport`, shaped to drop straight into the replay `Analysis` seam so
  `replay_run(session, run_id, analyse)` works on day one — AC-62 made concrete by a real analysis.
- **One rule-based finding**, deliberately trivial and honest (for example, a mass-write pattern
  over the filesystem sensor), producing a low-confidence verdict with its evidence, purely to
  exercise the path. The real rule pack, models and layers are v20 and v21.
- **`analysis:read` scope**, `GET /api/v1/runs/{run_id}/analysis`, and the migration for the new
  table.
- The AC-41 verdict-vocabulary test kept and re-scoped: descriptive stages stay clean; the new
  `app.analysis` package is the one place the words are allowed.

**The boundary v19 establishes:** the report is a conclusion *plus its evidence*, the verdict lives
in one package, and a run that observed nothing does not become clean. Everything after v19 adds
detection power inside a frame that already refuses an unsupported claim.

---

### v20 — Behaviour representation

Built. The three views the design calls for, each derived from the same event stream, with no
detection over any of them - the split v19 made between the report and the rule, one level up.

**Delivers**

- **`BehaviourGraph`** (`app/analysis/graph.py`): processes, files, registry keys and hosts as
  nodes; observed interactions as edges, aggregated per (source, target, action) so a loop is one
  edge with many observations. Every edge carries the indices of the events that drew it.
- **`ActionSequence`** (`app/analysis/sequence.py`): one `sensor/action` token per event in observed
  order, position equal to event index, with bigram and trigram counts and a repetition ratio.
- **`BehaviourEmbedding`** (`app/analysis/embedding.py`): a versioned, fixed-width, unit-length
  vector built by feature hashing over the sequence, the graph summary and the dynamic vector.
- **`SimilarityIndex`** (`app/analysis/similarity.py`): the protocol plus an exact, offline,
  in-memory backend, keyed to an embedding version it refuses to mix.
- Report fields, migration `0009`, read-schema exposure, `ANALYSIS_VERSION` at `2`, and AC-69 to
  AC-73.

**Three questions this version settled from working code.**

1. **What a report stores.** Summaries of the graph and the sequence, the embedding whole. Both
   views are exactly rebuildable from the retained events, so storing them per report would copy
   thousands of sample-derived paths and hosts into the database; an embedding is sixty-four floats
   the index is keyed to, and recomputing it on a later build would silently change what a stored
   neighbour meant.
2. **What the sequence alphabet is.** The sensor and the dotted action, and nothing from `target` or
   `details`. A sample that can write a path could otherwise write the vocabulary a model is later
   trained over - growing it without bound and poisoning it on the way.
3. **Which hash.** BLAKE2b from `hashlib`, not Python's `hash`, which is randomised per interpreter
   for strings. An index written today must match a vector built next month in another process, and
   a per-process hash would make stored neighbours quietly wrong rather than loudly broken. There is
   a test that runs the build in two subprocesses for exactly this reason.

**Where indexing happens.** Not inside `analyse`. The analysis stays a pure function of a run's
events - that is what makes it the replay seam and testable without a database - and `index_report`
is the one impure call beside it, so a re-analysis over ten thousand historical runs decides for
itself whether it is populating the index or only reading it.

**What v20 does not do.** No detection over the views (v21), no learned embedding and no approximate
nearest-neighbour backend (the protocol is the seam for when scale warrants one), and no
cross-run comparison of a single sample's behaviour, which belongs with v22b.

### v21 — Detection layers (sketch)

The four layers, each behind a small interface and each recording its own contribution to the
result: rule-based checks over the graph and sequence; a machine-learning classifier over the
concatenated feature vector; anomaly detection for novel behaviour; and similarity search over the
v20 embeddings. A combiner produces one verdict and one confidence, and records which layer
contributed what, so a verdict is always decomposable into the evidence and the layer that raised
it. This is the version where the experimental methodology (§8.11) — time-based splitting,
baselines, false-positive rate as the headline — starts to matter.

### v22 — Threat interpretation (sketch)

Map findings to MITRE ATT&CK techniques, each mapping carrying the evidence that justifies it;
compute the risk score and confidence value from the layer contributions; and expose the Stage 6
read API in full. The output is the exact input Stage 7's report generator consumes, with every
claim already cited.

### v22b — Calibrated evasion signal (sketch)

The piece deferred from v12c. v12b records *what a sample woke under*; v12c reports it as an ordinal
indication because the data to calibrate a number did not yet exist. With runs accumulating in the
telemetry store, v22b turns that evidence into a calibrated evasion signal — the novelty's final
form — computed over recorded campaigns, replayable, and versioned like every other model here.

---

## 5. Acceptance criteria to add

Continuing from AC-62. v19's and v20's criteria are stated; later versions' are added as each is built.

| ID | Requirement |
|---|---|
| AC-63 | Analysis over a stored run produces an `AnalysisReport` keyed by run id and analysis version, stored insert-only |
| AC-64 | The analysis runs through the replay seam with no provider and no machine, over a recorded run's stored events |
| AC-65 | The dynamic feature vector is versioned and total: the same shape is produced for any run, defaults present when a sensor recorded nothing |
| AC-66 | Every finding, and the verdict, carries the identifiers of the events that support it; an unsupported claim cannot be represented |
| AC-67 | A `no_activity_observed` run is never reported as clean; its analysis is `inconclusive` and records the run outcome beside the verdict (attaching the v12b evasion campaign as evidence is v22b) |
| AC-68 | Verdict vocabulary appears only in `app.analysis`; the descriptive stages remain clean, re-proving AC-41 with the boundary now crossed on one side only |
| AC-69 | The behaviour graph is derived from a run's events, with processes, files, registry keys and hosts as nodes, and every edge carries the indices of the events that drew it |
| AC-70 | The action sequence preserves the observed order, is bounded, and records when a cap removed a tail |
| AC-71 | The behaviour embedding is versioned, fixed-width and deterministic across processes: the same stored run re-analysed produces the same vector |
| AC-72 | Similarity search runs behind a protocol over an offline index, and neither the index nor a hit carries sample-derived text |
| AC-73 | No behaviour representation contains verdict vocabulary - AC-41's check extended to the three views inside the one package permitted to judge |

## 6. Open questions to settle before v19

1. **Verdict shape.** An ordinal band (as the evasion signal is), a bounded score, or both. The
   report's answer is likely a small band plus a confidence, deferred to the moment v19 has a real
   finding to attach it to — a score with no layer behind it yet would be a number pretending to
   mean something.
2. **Where analysis is triggered.** A worker step after detonation (mirroring the triage worker),
   an explicit re-analysis endpoint (mirroring v10 re-triage), or replay-only for now. The v18
   queue-vs-endpoint decision recurs here and is settled once there is a real consumer — most
   likely replay-only in v19, with the worker step following once the detection layers make it
   worth running automatically.
3. **Dynamic-vs-static join.** Whether the concatenated feature vector is its own versioned type or
   a pairing of the two existing ones. A v19 decision, shaped by what the v21 classifier will
   actually read.
4. **Report identity.** A run has one analysis per analysis version; a sample has many runs. Whether
   the read API answers per run, per sample (latest), or both — the `StaticReport` precedent is per
   sample, but analysis is per run because behaviour is per run.

## 7. Phase breakdown

### v19 phases

1. **The vector.** `DynamicFeatureVector` and `DYNAMIC_FEATURE_VECTOR_VERSION`, pure functions over
   `list[Event]`, unit-tested against synthetic traces — no storage, no verdict yet.
2. **The report type.** `AnalysisReport`, `Finding`, `EvidenceRef`, and the verdict/confidence
   fields, with the constraint that a finding cannot exist without evidence pinned by a test.
3. **The seam.** `analyse(events, static_features)` wired through `replay_run`, with one trivial
   rule-based finding, proving AC-64 over a stored run.
4. **Storage and read.** The table, the migration, `analysis:read`, the endpoint, and the AC-41
   re-scope test.
5. **Green.** Full suite, coverage gate, ruff, mypy strict.

### v20 phases

| Phase | Name | What it proves | Status |
|---|---|---|---|
| 20.1 | Behaviour graph | Nodes and edges derived from events, identity rules that do not merge distinct things, evidence on every edge, and caps that say what they refused | done |
| 20.2 | Action sequence | Observed order preserved, a closed token vocabulary, n-grams, and a length cap that drops a tail and records it | done |
| 20.3 | Behaviour embedding | A versioned fixed-width vector, deterministic across processes, with magnitude divided out so proportion decides similarity | done |
| 20.4 | Similarity index | The protocol the v21 layer codes against, an exact offline backend, and a version mismatch that raises rather than scoring | done |
| 20.5 | Wiring and storage | The views on the report, migration `0009`, the read schema, and `ANALYSIS_VERSION` bumped to `2` | done |
| 20.6 | Green | Unit suite, AC-69 to AC-73, the AC-41 vocabulary check extended to the views, ruff, mypy strict | done |

The evidence type moved to `app/analysis/evidence.py` in 20.1 and is re-exported from
`app.analysis.report`: the graph cites evidence on every edge and the report carries a graph
summary, so leaving the type beside the report would have made the two modules import each other.
A reference is the most widely depended-on type in the package and belongs at the bottom of its
import graph.

## 8. What Stage 6 deliberately does not do

- **No model training in v19.** The skeleton ships one hand-written rule so the path is exercisable
  without a trained artifact. Models arrive in v21, with the methodology to evaluate them honestly.
- **No report prose.** Turning findings into human-readable explanation is Stage 7. Stage 6 produces
  the structured verdict and its evidence; the language sits on top of it and cites it.
- **No new sensors or runs.** Stage 6 reads recorded telemetry. It never detonates, never touches a
  provider, and never adds an event — it reasons over the stream Stages 3–5 produced.
