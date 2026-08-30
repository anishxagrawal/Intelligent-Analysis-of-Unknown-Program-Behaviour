# Stage 2 — Static Triage: plan

Status: v6 to v10 built and green; Stage 2 complete. Stage 1 (v0–v5) is complete.

This plan follows the method already established in `VERSIONS.md`: each version is a
coherent block, work runs as a vertical slice through routes, services, domain and
tests, every version ends green, and protocols are extracted from working code rather
than predicted in advance.

Versions continue the existing sequence: **v6 through v10**. As before, version numbers
and stage numbers are unrelated — v10 means "Stage 2 is implemented and verified".

---

## 1. What Stage 2 is for

Static triage runs before execution. It is fast, costs no virtual machine time, and is
the only signal available when a sample refuses to run. From `docs/Project-Report.md`
§8.3 it must produce:

- **Identification** — exact hashes, import hash, fuzzy hashes for near-match detection
- **Structure** — headers, sections, per-section entropy, overlay, compile timestamp
- **Content** — imports, strings, resources, candidate indicators (URLs, IPs, hosts)
- **Packing** — packer and obfuscator detection from signatures and entropy patterns
- **Reputation** — code signature validity, known-good allowlist, hash lookups

Output: a static feature vector, an early risk signal, and a recommended detonation
profile.

## 2. Boundaries this stage must protect

Stage 1 held one boundary: it formed no opinion about a file. Stage 2 relaxes that
boundary in exactly one direction and no further, so the new boundaries must be written
down before any code is.

**Stage 2 describes, it does not judge.** It may say "section `.text` has entropy 7.94
and no recognised imports". It may not say "malicious". There is no verdict field, no
`clean`, no `malicious`, and no score presented as a probability of maliciousness.
Classification is Stage 6, and it needs dynamic evidence that Stage 2 does not have.

**The "early risk signal" is a triage priority, not a verdict.** It answers "how much
sandbox time is this worth, and in what configuration", which is a scheduling question.
It is computed by explicit, versioned rules whose inputs are recorded, so any value can
be explained by pointing at the features that produced it. If it ever starts being read
as a verdict, the field name is wrong and should change.

**`RunOutcome` is untouched.** All five values describe what happened when a sample was
executed. Static triage executes nothing, so it produces none of them. A job that has
been triaged but not detonated is not `finished`.

**Sample-derived text is data, never instruction.** Strings, filenames inside archives,
resource names, certificate subjects and indicator candidates are all attacker-controlled.
They are stored as opaque data, never interpolated into a command line, never used as a
filesystem path, and never rendered inline. This is the same rule Stage 7 will need for
the language model, established early where it is cheap.

**Nothing is executed and nothing is unpacked into the host.** Triage parses bytes. It
does not run the sample, does not load it as a library, does not invoke an installed
system tool on it in a way that could execute it, and does not write attacker-named files.

## 3. Where the analysis lives

**Triage results belong to the sample, not the job.** File type already lives on `Sample`
for the same reason: the analysis is a property of the content, which does not change
when the file is renamed or resubmitted. A second submission of identical bytes reuses
the existing report rather than re-parsing, which is the same deduplication argument that
shaped v2.

This makes replay natural. Every report records the analyzer version that produced it, so
"re-triage everything analysed before version X" is a query rather than an archaeology
project — the same property Stage 5 will need for replaying rule packs over stored
telemetry.

## 4. The parser is the attack surface

This is the biggest new risk in the project so far, and it is worth stating plainly.
Stage 1 hashed bytes and looked at 512 header bytes. Stage 2 hands attacker-controlled
bytes to format parsers, and malformed-input crashes in binary parsers are a well-known
class of bug. Assume every parser is exploitable.

Mitigations, in order of importance:

1. **Parse out of process.** Each analyzer runs in a child process with a wall-clock
   timeout, a memory cap, and no network. A parser that hangs, allocates without bound or
   dies takes its own process with it and returns a recorded failure, not a dead worker.
2. **Failure is a first-class result.** Every analyzer records `ok`, `failed` with a
   reason, or `skipped` with a reason. A parse failure is itself a triage signal — it
   frequently means deliberate malformation — so it is stored, not swallowed.
3. **Hard caps on everything unbounded.** String count and length, section count, resource
   count and size, archive entry count, uncompressed-to-compressed ratio, and nesting
   depth. Every cap is configuration, and hitting one is recorded on the report.
4. **No recursive extraction into the host filesystem by default.** Archive contents are
   inspected through streaming reads with the caps above. Extracting a member to a real
   file is a later, explicitly-gated decision.
5. **Third-party parsers stay behind our own interface** so a library can be replaced
   after a CVE without touching callers.

## 5. Version breakdown

| Version | Name | Difficulty | Estimate | What exists at the end |
|---|---|---|---|---|
| **v6** | Triage Skeleton | Moderate | 2–3 days | A report row per sample, an analyzer protocol, the worker running triage, a read endpoint |
| **v7** | Structure Analysis | **Hard** | 3–4 days | PE/ELF/Mach-O parsed out of process: sections, entropy, imports, exports, imphash, overlay |
| **v8** | Content Extraction | Moderate | 2–3 days | Strings, indicator candidates, resources, and safe inspection of archives, OLE and OOXML |
| **v9** | Packing and Reputation | Moderate–Hard | 3–4 days | Packer detection, rule packs, Authenticode verification, allowlist, pluggable reputation |
| **v10** | Feature Vector and Profile | Moderate | 2–3 days | Stable feature vector, triage signal, detonation profile, re-triage, coverage gate, Stage 2 complete |

Roughly 12–17 days at the same pace as Stage 1.

---

### v6 — Triage Skeleton

**Goal:** one end-to-end static analysis path that produces a stored, readable report,
with no format-specific parsing in it at all.

The v1 lesson applied again: prove the plumbing before the substance. If format parsing
and the persistence, subprocess, worker and API wiring arrive together, every failure has
two possible causes.

**Delivers**
- `StaticReport` table keyed by `sample_sha256` plus `analyzer_version`, holding status,
  timings, per-analyzer results and a raw feature document (JSONB)
- `Analyzer` protocol — extracted, per the project rule, from the first two working
  analyzers rather than written first
- A registry that selects analyzers by `FileType`, so a PE gets PE analyzers and an
  unknown file still gets the universal ones
- Universal analyzers only: size, whole-file entropy, the hash set already computed in v2,
  a fuzzy hash, and a byte-histogram summary
- Out-of-process execution harness with timeout and memory cap, plus the failure and
  cap-hit recording described in §4
- Worker step: after `start`, run triage, store the report, then hand off as before
- `GET /api/v1/samples/{sha256}/triage` and `GET /api/v1/jobs/{id}/triage`, behind a new
  `triage:read` scope
- Alembic migration; a test corpus of purpose-built harmless files, committed as a
  generator script rather than as binaries

**Deliberately absent:** any executable-format parsing.

**What v6 actually shipped, against the list above.** Everything except two items, and
both were deferred rather than forgotten:

* **No fuzzy hash.** TLSH and ssdeep are both native dependencies, and neither earns its
  build cost until there is a corpus to match against. It moves to v9, beside the other
  identification-by-comparison work.
* **No test corpus generator.** The v6 analyzers count bytes, so a handful of byte
  strings written in the tests prove them completely. A generator of purpose-built
  harmless binaries is what v7 needs, and it belongs to v7 where its shape is decided by
  the parsers it has to feed.

Two things arrived that the list did not name: `chunk_entropy`, because whole-file
entropy is too weak a summary to be the only entropy measure, and the deliberate
decision that triage failure does not fail the job.

**Decision to make first:** whether triage failure fails the job. It should not. A sample
that cannot be triaged is still a sample worth detonating, and a triage failure that
blocks the pipeline turns a parser bug into an outage.

### v7 — Structure Analysis

**Goal:** the executable formats are parsed properly, and the parsing cannot take the
system down.

**Delivers**
- PE analyzer: headers, machine type, subsystem, compile timestamp, sections with entropy
  and characteristics, data directories, imports and exports, imphash, rich header hash,
  overlay presence, size and entropy, TLS callbacks, resource directory summary
- ELF and Mach-O analyzers: sections and segments, dynamic symbols, linked libraries,
  entry point, stripped or not
- A shared normalised structure model, so downstream code sees "sections with entropy"
  rather than three library-specific shapes
- Adversarial parser tests: truncated files, contradictory headers, absurd section counts,
  overlapping sections, huge declared sizes, and a file that is a valid PE *and* a valid ZIP
- Timeout, memory-cap and crash paths tested by construction, not by hope

**Main risk:** treating library output as trustworthy. Parsers report what the header
claims; a section can claim a size larger than the file. Every derived number is computed
against actual file bounds, and any contradiction between the claim and reality is itself
recorded as a feature.

### v8 — Content Extraction

**Goal:** the readable content of a sample becomes searchable data without ever becoming
executable behaviour.

**Delivers**
- ASCII and UTF-16LE string extraction with a minimum length and per-string and total caps
- Indicator candidates: URLs, IPv4/IPv6, domains, email addresses, registry paths, file
  paths, mutex-like names — stored **as candidates**, with the offset they came from, and
  defanged when rendered
- Resource extraction summary for PE, including embedded-file detection by magic bytes
- Archive inspection: entry list, sizes, ratios, nesting depth, encryption flags, all
  under the §4 caps, with a decompression-bomb refusal recorded rather than raised
- OLE and OOXML inspection: streams, macro presence and macro source extracted as data,
  external relationships, DDE fields
- Deliberate non-goal: no macro deobfuscation, no script emulation, no interpretation of
  what any of it means

**Main risk:** indicator extraction quietly becoming detection. `evil.com` in a string
table is a candidate, not a finding; confirming it is Stage 6's job with dynamic evidence.

### v9 — Packing and Reputation

**Goal:** the two questions that change how a sample must be detonated.

**Delivers**
- Packing signals: entropy distribution across sections, a small `.text` beside large
  high-entropy sections, import-table poverty, non-standard section names, an entry point
  outside the first section, self-modifying section characteristics
- A versioned rule pack (YARA-format rules, or an equivalent internal format if the
  dependency proves unwelcome) evaluated with a timeout, its version recorded on the report
- Authenticode verification: signature present, chain valid, timestamp, signer subject —
  recorded as facts, with "signed" never treated as "safe"
- A known-good allowlist keyed by SHA-256, with provenance for each entry
- `ReputationSource` protocol with an offline default. **No network lookups by default.**
  Submitting a sample hash to a third party discloses that you hold the sample, which for
  a targeted sample tells the attacker they were caught. It is opt-in, per source, logged.

**Risk to resist:** packer *identification* by name. "Packed, high confidence" is
supportable from entropy and imports; "packed with UPX 3.96" needs signatures that age
badly. Prefer the honest coarse answer, as with v4's `unknown` file type.

### v10 — Feature Vector and Profile

**Goal:** Stage 2 emits the two artifacts the rest of the system consumes, and Stage 2 is
provably finished.

**Delivers**
- `StaticFeatureVector` — a stable, versioned, explicitly named schema. This is the second
  most important interface in the project after Stage 5's event schema, because Stage 6
  concatenates it with dynamic features. Version it from the first commit.
- Triage signal: an ordinal priority with the contributing features recorded beside it,
  and the guarantee in §2 enforced by test — no verdict vocabulary anywhere in the output
- `DetonationProfile` recommendation, computed by versioned rules and consumed by Stage 3:
  execution method (direct, host process with a chosen export, interpreter, macro-enabled
  host application), suggested arguments, privilege level, a timeout multiplier for packed
  or delay-heavy samples, and a note of what evidence chose each field
- Re-triage: `POST /api/v1/samples/{sha256}/triage` re-runs under the current analyzer
  version, keeping the prior report rather than overwriting it
- Backfill script for samples analysed by older analyzer versions
- Coverage gate held at 90%, ruff clean, mypy strict clean, `ACCEPTANCE.md` and
  `VERSIONS.md` updated, and an honest "what this does not mean" section as in v5

---

## 6. Acceptance criteria to add

Continuing the existing numbering from AC-25.

| ID | Requirement |
|---|---|
| AC-26 | Triage produces a stored report keyed by sample and analyzer version |
| AC-27 | Resubmitting identical bytes reuses the existing report rather than re-analysing |
| AC-28 | A parser that hangs is killed at the timeout and recorded as failed |
| AC-29 | A parser that crashes does not stop the worker or fail the job |
| AC-30 | Analyzer memory is capped; a decompression bomb is refused and recorded |
| AC-31 | Every cap hit is recorded on the report rather than silently truncating |
| AC-32 | PE sections, entropy, imports and imphash match known values for the test corpus |
| AC-33 | A header claim contradicting the real file size is recorded as a contradiction |
| AC-34 | Strings and indicators are stored as candidates with offsets, and are never executed or used as paths |
| AC-35 | Archive inspection enforces entry count, ratio and depth limits |
| AC-36 | Macro presence and source are extracted as inert data from OLE and OOXML |
| AC-37 | Packing signals are computed and reported without naming a specific packer version |
| AC-38 | Authenticode status is recorded, and a valid signature never reduces triage priority to zero |
| AC-39 | No reputation source performs a network lookup unless explicitly enabled |
| AC-40 | The static feature vector is versioned and schema-validated |
| AC-41 | No Stage 2 output contains verdict vocabulary (`clean`, `malicious`, `benign`) |
| AC-42 | A detonation profile is produced for every supported file type, with evidence for each field |
| AC-43 | Re-triage creates a new report and preserves the previous one |
| AC-44 | Triage never transitions a job to `finished` and never sets a `RunOutcome` |

## 7. Open questions to settle before v6

1. ~~**Parser libraries.**~~ **Settled in v7: pefile and pyelftools.** Both are pure
   Python. LIEF covers all three formats behind one API and is the industry default, but
   it is native code being handed deliberately malformed input, and its failures are
   memory-safety faults rather than exceptions. The isolation harness contains those
   either way; choosing pure Python means most of them never happen. Mach-O is not
   covered by either library and gets a small in-house header and load-command reader,
   which the format is simple enough to justify.
2. **Fuzzy hashing.** TLSH builds cleanly and is the default assumption here; ssdeep is
   more widely indexed by external corpora but is painful to build on Windows.
3. ~~**Rule engine.**~~ **Settled in v9: an internal matcher.** yara-python is a native
   dependency in the hot path, handed hostile bytes, with an evaluation cost that is hard
   to bound. The engine written instead matches literal text and hex patterns with `any`,
   `all` or a count, and has no regular expressions - a backtracking pattern language
   would make the timeout the only defence against a crafted input. The cost is the
   external rule ecosystem, which is real and was accepted knowingly.
4. **Report storage shape.** A typed column set is queryable and rigid; a JSONB document
   is flexible and easy to leave unvalidated. The likely answer is both — typed columns
   for what is queried and indexed, JSONB for the full raw result.
5. **Where triage runs.** Inside the existing worker, or in a separate triage worker with
   its own queue. Separate scales independently and matches Stage 3 arriving later;
   combined is simpler now. This is the one choice worth deferring until v6 has a working
   path.

## 8. Phase breakdown

Each version is delivered as a sequence of phases. A phase is the smallest unit that can
be written test-first and left green: tests are written before the code they describe, and
the next phase does not begin until the whole suite passes, ruff is clean and mypy strict
is clean. This is the same "every version ends green" rule applied one level down.

### v6 phases

| Phase | Name | What it proves | Status |
|---|---|---|---|
| 6.1 | Triage vocabulary | `AnalyzerStatus`, `AnalyzerResult`, `TriageStatus`, report assembly, and the invariants that make a failure impossible to record dishonestly | done |
| 6.2 | Universal analyzers | Entropy, byte histogram, printable ratio and size computed by streaming, with known-value tests | done |
| 6.3 | Analyzer protocol and registry | Selection by `FileType`, universal analyzers always run, a failing analyzer never stops the others | done |
| 6.4 | Isolation harness | Analyzers run in a child process with a timeout and a memory cap; hangs and crashes become recorded failures | done |
| 6.5 | Persistence | `StaticReport` model, migration, and lookup by `(sha256, analyzer_version)` | done |
| 6.6 | Triage service and worker step | The worker triages a claimed job; triage failure never fails the job and never sets a `RunOutcome` | done |
| 6.7 | Read API | `triage:read` scope, `GET /samples/{sha256}/triage`, `GET /jobs/{id}/triage` | done |
| 6.8 | Acceptance and release | AC-26 to AC-31 as tests, docs updated, coverage gate held | done |

### v7 phases

| Phase | Name | What it proves | Status |
|---|---|---|---|
| 7.1 | Corpus and structure model | Purpose-built harmless binaries generated by code, and one normalised shape for sections and imports across three formats | done |
| 7.2 | PE structure | Headers, machine type, subsystem, timestamp, sections with entropy, overlay | done |
| 7.3 | PE imports and exports | Imported and exported symbols, imphash, import-table poverty | done |
| 7.4 | Adversarial robustness | Truncated files, contradictory headers, absurd counts, a file that is a valid PE *and* a valid ZIP | done |
| 7.5 | ELF structure | Sections and segments, dynamic libraries, entry point, stripped or not | done |
| 7.6 | Mach-O structure | In-house header and load-command reader, fat binaries declined rather than guessed | done |
| 7.7 | Wiring and acceptance | Format analyzers in the default registry, AC-32 and AC-33, docs | done |

The corpus comes first because every later phase needs something to parse, and a corpus
built by code rather than committed as binaries is one that can be regenerated, varied,
and deliberately corrupted.

### v8 phases

| Phase | Name | What it proves | Status |
|---|---|---|---|
| 8.1 | Strings | ASCII and UTF-16LE runs extracted by streaming, with offsets, bounded in count and length | done |
| 8.2 | Indicator candidates | URLs, addresses, hosts, registry and file paths recorded as candidates with the offset they came from | done |
| 8.3 | PE resources | The resource tree summarised, and embedded files recognised by their magic bytes | done |
| 8.4 | Archives | Entries listed under count, ratio and depth caps; a decompression bomb refused and recorded rather than expanded | done |
| 8.5 | OLE and VBA | Compound-file streams listed, macro presence recorded, and macro source recovered as inert text | done |
| 8.6 | OOXML documents | Parts, external relationships, remote templates and DDE fields, over the archive limits from 8.4 | done |
| 8.7 | Wiring and acceptance | The new analyzers in the default registry, AC-34 to AC-36, AC-30 completed, docs | done |

The order is deliberate: strings first because every later phase produces text that has
to be treated the same way, and archives before documents because an OOXML file *is* a
ZIP and inherits the caps proved in 8.4.

### v9 phases

| Phase | Name | What it proves | Status |
|---|---|---|---|
| 9.1 | Packing signals | Entropy distribution, import poverty, section naming and entry-point placement reported as named signals with the evidence for each | done |
| 9.2 | Rule pack | A versioned pack of byte and text patterns, evaluated under a time bound, with the pack version recorded on every report | done |
| 9.3 | Code signing | Authenticode presence, signer details and digest comparison, recorded as facts - with what is *not* verified stated as plainly as what is | done |
| 9.4 | Allowlist | Known-good digests with provenance for each entry, consulted locally | done |
| 9.5 | Reputation sources | A `ReputationSource` protocol with an offline default, and no network lookup unless one is explicitly enabled | done |
| 9.6 | Wiring and acceptance | The new analyzers in the default registry, AC-37 to AC-39, docs | done |

Two things shape this version more than the rest.

**"Packed" is a description, not a verdict.** Entropy, import poverty and unusual section
names describe how a file was built. Installers, protected commercial software and
compressed resources all look the same way. So v9 reports named signals with the numbers
behind them, and refuses to name a packer or a version: those need signatures that age
badly, and a wrong name is worse than none.

**Nothing reaches the network.** Submitting a hash to a third party discloses that this
system holds the sample, and for a targeted sample that tells the attacker they were
caught. Every reputation source is offline by default, opt-in per source, and logged.

Later versions are phased the same way, one phase per analyzer family, and are broken out
when the version begins rather than now.

### v10 phases

| Phase | Name | What it proves | Status |
|---|---|---|---|
| 10.1 | Feature vector | A fixed, named, versioned projection of a report, validated by construction and total across file types | done |
| 10.2 | Triage signal | An ordinal priority with the features that raised and lowered it, floored so a signature never buys a skip | done |
| 10.3 | Detonation profile | Execution method, arguments, privilege and timeout multiplier for every supported type, each with its evidence | done |
| 10.4 | Re-triage and wiring | `POST /samples/{sha256}/triage` under `triage:write`, and the vector, signal and profile embedded in the triage read | done |
| 10.5 | Backfill and acceptance | A backfill script for stale analyzer versions, AC-40 to AC-44, docs and the coverage gate | done |

The order mirrors the earlier versions: the artifact the rest of the pipeline depends on
comes first, the decision built from it second, and the endpoint that produces both on
demand last. The vector, signal and profile are derived from an immutable report on read
rather than stored, so the version bumps that govern them are code changes rather than
migrations.

## 9. Workflow at the end of Stage 2

```
POST /api/v1/submissions
      |  authenticated, rate limited, streamed, hashed, encrypted, stored
      v
Job created (queued) -> sample row, file type from magic bytes
      v
Worker claims job (SELECT ... FOR UPDATE SKIP LOCKED), status -> running
      v
Existing report for this sha256 at the current analyzer version?
      |-- yes: reuse it, no parsing
      |-- no:  registry picks analyzers by file type
      |          universal: size, entropy, hashes, fuzzy hash
      |          structure: PE / ELF / Mach-O, out of process, timeout + memory cap
      |          content:   strings, indicator candidates, resources, archive, OLE/OOXML
      |          packing:   entropy heuristics + rule pack
      |          reputation: signature, allowlist, offline sources
      |        each analyzer returns ok / failed / skipped; failures are recorded
      v
StaticReport stored, keyed by (sha256, analyzer_version)
      v
StaticFeatureVector + triage signal + DetonationProfile computed
      v
Job stays running, now carrying a profile, and waits for Stage 3
GET /api/v1/jobs/{id}/triage returns the report; no verdict anywhere in it
```
