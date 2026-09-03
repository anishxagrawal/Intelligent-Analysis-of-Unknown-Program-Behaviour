# Stage 5 — Data Collection and Normalisation: plan

Status: v17 and v18 built and green; Stage 5 complete. Stages 1–2 complete; Stage 3 (v11–v12c) and
Stage 4 core (v14–v16) built.

Method as before: each version a coherent, vertical slice, ending green; the event schema (v14)
is the fixed interface this stage collects into.

---

## 1. What Stage 5 is for

From `docs/Project-Report.md` §8.6: raw sensor output is parsed into the one event schema, then
deduplicated, timestamped consistently, and enriched; high-volume streams are sampled; normalised
events go through a queue into a durable telemetry store. Because raw normalised events are
retained, a new rule pack can be replayed over every historical run without touching a VM again.

That last property - **replay** - is the reason this stage matters as much as it does: it decouples
the expensive, VM-bound act of detonation from the cheap, repeatable act of analysis.

## 2. Boundaries this stage must protect

**Normalisation orders and deduplicates; it does not judge.** No event gains an opinion here.

**Truncation is never silent.** Dedup counts and volume drops are recorded on the trace, so a
capped stream says so rather than reading as complete.

**Retained events are replayable.** What is stored is enough to re-run analysis from, so a changed
rule or model can be applied to history without re-detonating.

## 3. Version breakdown

| Version | Name | Difficulty | Estimate | What exists at the end | Status |
|---|---|---|---|---|---|
| **v17** | Normalisation | Moderate | 2-3 days | Many event sources merged into one ordered, deduplicated, bounded stream, with what that cost recorded | done |
| **v18** | Telemetry store and replay | **Hard** | 3-4 days | A durable store of normalised traces, and replay - re-running analysis over recorded runs without a VM | done |

### v17 — Normalisation

**Goal:** turn the several event sources a run produces into the single clean stream every later
stage reads.

**Delivers**
- `normalise_events`: merge the sensor agent, the simulated internet and the run's own events into
  one deterministic timeline, ordered independently of which source reported first
- Exact-duplicate collapse, with the count kept - two sensors reporting one event is one event
- A volume bound, with the number dropped recorded and the trace marked truncated - a chatty or
  hostile sample cannot swamp the collector, and cannot do so silently

**The boundary this version defends:** normalisation adds order and removes duplicates; it adds no
opinion, and it never hides what it collapsed or capped.

**Deferred with a reason:** context enrichment (threat-intel matches) needs external data and is a
later concern; statistical sampling beyond a head-cap is deferred until real volumes show it is
needed.

### v18 — Telemetry store and replay

**Goal:** retain a run's normalised events so analysis can be re-run over history without a VM.

**Delivers**
- `TelemetryTrace`: a run's normalised event stream, stored insert-only and keyed to the run, with
  the dedup and drop counts so a replay knows whether the stream was collapsed or capped
- A detonation stores its trace as it records the run, so telemetry is retained by default
- Replay: `replay_run` and `replay_sample` hand a stored run's events to any analysis function -
  no provider, no machine - which is the decoupling of expensive detonation from cheap analysis.
  A behaviour summary is included as the example analysis; the real ones are Stage 6

**The boundary this version defends:** a trace is written once and read back faithfully; replay
reads exactly what a live analysis would have, and knows if the stream was truncated.

## 4. Acceptance criteria

Continuing from AC-58.

| ID | Requirement |
|---|---|
| AC-59 | A run's event sources are merged into one deterministically ordered, deduplicated stream, with duplicates counted rather than silently dropped |
| AC-60 | The normalised stream is volume-bounded; a stream over the cap records how many events were dropped and is marked truncated |
| AC-61 | A detonation retains its normalised trace, keyed to the run and reconstructable faithfully |
| AC-62 | Analysis can be replayed over a recorded run's stored events with no provider or machine involved |

## 5. Open questions to settle before v18

1. **Store shape.** Normalised events as JSONB documents per run, or typed rows per event. The
   report's answer is likely both - typed columns for what is queried, JSONB for the raw stream -
   deferred to v18 when there is a real query to shape it.
2. **Replay granularity.** Replay a whole run, or a selection; and how a replay records which rule
   or model version it ran under, so a re-derived result is traceable. A v18 decision.
3. **The queue between detonation and analysis.** The design puts a queue there to decouple
   detonation rate from analysis rate; whether that reuses the v3 job queue or is its own is a
   v18 question, settled once there is a real consumer.
