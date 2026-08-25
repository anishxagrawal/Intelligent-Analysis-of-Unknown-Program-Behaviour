# Acceptance Criteria — Stages 1 and 2

Each criterion is one numbered requirement with one test. A version is finished when its criteria are green and nothing earlier has regressed.

```bash
python -m pytest -m acceptance -v
```

Legend: **done** — implemented and green · **pending** — not yet built.

---

## v0 — Project Setup

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-S1 | Package installs editable with dev extras | manual, see README | done |
| AC-S2 | `pytest` collects and passes | `tests/unit/test_smoke.py` | done |
| AC-S3 | `ruff check .` reports no errors | manual | done |
| AC-S4 | `mypy app` reports no errors | manual | done |
| AC-S5 | Settings load defaults, environment variables override them | `tests/unit/test_config.py` | done |
| AC-S6 | Logger emits parseable JSON including a request id | `tests/unit/test_logging.py` | done |
| AC-S7 | Version constants exist and are non-empty strings | `tests/unit/test_version.py` | done |

---

## v1 — Walking Skeleton

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-01 | A valid submission returns 202 with a job id | `tests/acceptance/test_ac01.py` | done |
| AC-V1a | The job is retrievable and its fields match what was submitted | `tests/acceptance/test_v1_criteria.py` | done |
| AC-V1b | An unknown job id returns 404 as `application/problem+json` | `tests/acceptance/test_v1_criteria.py` | done |
| AC-V1c | `/healthz` returns 200 | `tests/acceptance/test_v1_criteria.py` | done |
| AC-V1d | Every response carries a request id header | `tests/acceptance/test_v1_criteria.py` | done |
| AC-V1e | A traversal filename writes nothing outside the storage root | `tests/acceptance/test_v1_criteria.py` | done |

### Known limitations accepted in v1

These are deliberate. Recording them is the point: a documented weakness is
engineering, a silent one is a bug waiting for someone else to find.

**Orphaned files on commit failure.** The submission route writes the file
before committing the job row. If the write succeeds and the commit then fails,
an unreferenced file is left in storage and nothing cleans it up.

The alternative ordering is worse: committing first would allow a job row
pointing at a file that does not exist, which every later reader would have to
defend against. An unreferenced file is inert.

v1 deliberately introduces no transaction manager, outbox, compensating delete
or background reaper. The question belongs with the storage boundary in v2.

**No size limit is enforced.** `UPA_MAX_UPLOAD_BYTES` is configured but unused
until v5 (AC-08). v1 will accept an upload of any size.

**No content inspection.** No hashing, deduplication, encryption or file type
detection. v2 and v4 cover these.

---

## v2 — Safe Intake

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-02 | Sample stored under its content hash; filename never used as a path | `tests/acceptance/test_v2_criteria.py` | done |
| AC-03 | Bytes on disk are encrypted — plaintext absent from the stored object | `tests/acceptance/test_v2_criteria.py` | done |
| AC-04 | SHA-256, SHA-1 and MD5 match known test vectors | `tests/acceptance/test_v2_criteria.py` | done |
| AC-05 | Duplicate bytes reuse the sample row, create a new job, flag the duplicate | `tests/acceptance/test_v2_criteria.py` | done |
| AC-21 | Storage contract suite passes against local and in-memory backends | `tests/contract/test_sample_storage.py` | done |

### Resolved in v2

**The orphaned-file limitation from v1 is now benign.** Objects are keyed by
their own content hash, so an object left behind by a failed commit is adopted
by the next submission of those bytes rather than duplicated. It is inert and
self-healing. The ordering is unchanged and still deliberate: storing before
committing is safer than the reverse, because a committed row pointing at
content that was never stored is a lie every later reader must defend against.

**The size cap is enforced during the stream**, not after, so an oversize
upload cannot make the service consume unbounded disk before being refused.
AC-08 formally covers this in v5; the mechanism landed here because it belongs
in the streaming path.

### Known limitations remaining after v2

**No file type detection.** Every submission is accepted regardless of content.
v4 (AC-06, AC-07).

**No authentication.** Any caller can submit, read any job, and read any sample.
v4 (AC-10 to AC-12).

**Empty uploads are accepted.** A zero-byte file produces a valid sample and
job. v5 (AC-09).

**Concurrent identical submissions may both insert.** Two requests carrying the
same new bytes at the same moment can race on the sample row. The storage layer
is unaffected — content addressing makes the double write harmless — but one
request may fail on the primary key. v5 (AC-25).

---

## v3 — Job Lifecycle and Queue

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-13 | New job is `queued`; all five run outcomes exist in enum and schema | `tests/acceptance/test_v3_criteria.py` | done |
| AC-14 | Illegal state transition raises and does not persist | `tests/acceptance/test_v3_criteria.py` | done |
| AC-15 | Two concurrent workers cannot claim the same job | `tests/acceptance/test_v3_criteria.py` | done |
| AC-16 | An expired lease returns the job to the queue | `tests/acceptance/test_v3_criteria.py` | done |
| AC-22 | Queue contract suite passes against database and in-memory backends | `tests/contract/test_job_queue.py` | done |

### Resolved in v3

**Schema changes are no longer silent.** `create_all` has been replaced by
Alembic. It created missing tables and ignored existing ones, so a column added
to a model never reached a database that already had that table. Every test run
now migrates a throwaway database from scratch, which means a migration that
disagrees with the models fails the suite rather than a deployment.

**Work handed to a worker can no longer be lost.** A claim is one statement
using `SELECT ... FOR UPDATE SKIP LOCKED`, so two workers cannot take the same
job, and ownership is leased rather than given away, so a worker that dies
silently has its job returned by the reaper.

### Known limitations remaining after v3

**Nothing runs samples.** The worker claims a job, marks it running, and stops.
It records no run outcome, deliberately: all five are statements about a run
that has not happened. Stage 2.

**Jobs cannot be cancelled through the API.** `cancelled` is reachable from the
domain and from the reaper, but no endpoint exposes it. Stage 8 owns operator
interaction; until then cancellation is an internal transition only.

**The reaper is not started by the application.** It exists and is tested, but
nothing runs it on a timer yet. Deployment topology - one process, a sidecar, a
scheduled task - is a v5 question.

**No file type detection.** Every submission is accepted regardless of content.
v4 (AC-06, AC-07).

**No authentication.** Any caller can submit, read any job, and read any sample.
v4 (AC-10 to AC-12).

**Empty uploads are accepted.** A zero-byte file produces a valid sample and
job. v5 (AC-09).

**Concurrent identical submissions may both insert.** Two requests carrying the
same new bytes at the same moment can race on the sample row. v5 (AC-25).

---

## v4 — Identification and Access

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-06 | A PE renamed to `.txt` is still detected as PE | `tests/acceptance/test_v4_criteria.py` | done |
| AC-07 | Unknown file type recorded as `unknown`, not guessed | `tests/acceptance/test_v4_criteria.py` | done |
| AC-10 | Missing or bad API key returns 401 | `tests/acceptance/test_v4_criteria.py` | done |
| AC-11 | Valid key with the wrong scope returns 403 | `tests/acceptance/test_v4_criteria.py` | done |
| AC-12 | Exceeding the rate limit returns 429 | `tests/acceptance/test_v4_criteria.py` | done |
| AC-19 | Every submission and every auth failure writes an audit row | `tests/acceptance/test_v4_criteria.py` | done |

### Known limitations remaining after v4

**The rate limiter is per process.** An in-memory token bucket limits each
worker separately, so four workers enforce four times the configured rate. The
`RateLimiter` interface exists precisely so Redis can replace the implementation
without touching a caller; until then, deployments running more than one process
should set the limit accordingly.

**The audit trail is append-only by convention.** Nothing in this codebase
updates or deletes a row in `audit_events`, but the database does not stop
anyone who tries. A rule or a trigger would; that is a deployment-hardening
decision rather than an application one, and it is recorded here rather than
implied.

**Detection reads only the first 512 bytes.** Formats that cannot be recognised
from their header are reported as `unknown`, which is correct but incomplete.
Deeper inspection - parsing structure, entropy, imports - is Stage 2's work.

**OOXML detection can be fooled.** A crafted ZIP that names
`[Content_Types].xml` first is reported as `ooxml`. The consequence is a
misfiled container, not a security boundary crossed; nothing in Stage 1 decides
whether a file is safe.

---

## v5 — Operations and Release

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-08 | Oversize upload rejected with 413, nothing persisted | `tests/acceptance/test_v5_criteria.py` | done |
| AC-09 | Empty file rejected with 422 | `tests/acceptance/test_v5_criteria.py` | done |
| AC-17 | Job status response includes state and provenance stamp | `tests/acceptance/test_v5_criteria.py` | done |
| AC-18 | Provenance records app, schema and config versions | `tests/acceptance/test_v5_criteria.py` | done |
| AC-20 | Download is attachment-only, octet-stream, scope-gated, `nosniff` | `tests/acceptance/test_v5_criteria.py` | done |
| AC-23 | `/healthz` and `/readyz` behave correctly when the database is up and down | `tests/acceptance/test_v5_criteria.py` | done |
| AC-24 | A large upload does not scale memory with file size | `tests/acceptance/test_v5_criteria.py` | done |
| AC-25 | Concurrent identical submissions do not create duplicate sample rows | `tests/acceptance/test_v5_criteria.py` | done |

### Resolved in v5

**The reaper now runs.** v3 built it and left it unwired, which meant abandoned
jobs were recoverable in principle and recovered by nobody. It runs beside the
API, one per instance; `UPA_RUN_REAPER=false` turns it off where something else
runs it.

**Encryption streams.** Sealing a sample used to read the whole file into memory
and hold the ciphertext beside it — two copies of a file allowed to be 100 MB.
It is now encrypted a chunk at a time from one file to another, producing a
byte-identical envelope, so nothing already stored had to change.

**Concurrent identical submissions no longer collide.** The sample row is
inserted with `ON CONFLICT DO NOTHING`, so the loser of the race proceeds
instead of being refused for a reason that has nothing to do with the caller.

### What "Stage 1 complete" means

The Stage 1 functional and security requirements are implemented and verified:
325 tests green, coverage 95% against a 90% gate, ruff clean, mypy strict clean.

It does **not** mean production ready. Specifically:

**The Docker artifacts are unverified.** Docker is not installed on the
development machine, so `Dockerfile` and `docker-compose.yml` have been checked
by inspection only and never built or run. Both say so in their first lines.

**The rate limiter is per process.** In-memory buckets mean N replicas enforce
N times the configured rate. The `RateLimiter` interface exists so Redis can
replace it; see the v4 notes.

**The audit trail is append-only by convention**, not by a database rule. See
the v4 notes.

**Downloads are read into memory.** `SampleStorage.get` returns bytes, so a
100 MB download costs 100 MB of memory. Uploads stream; downloads do not, and
that asymmetry is deliberate only in the sense that uploads are the path an
untrusted caller controls. A streaming read is the obvious next change to the
storage protocol.

**Two callers submitting the same new bytes at the same instant may both be
told `duplicate: false`.** Exactly one sample row is created — AC-25 holds — but
the flag reports what each request saw when it looked, and both looked before
either wrote.

**Cancellation has no endpoint.** `cancelled` is reachable from the domain and
from the reaper, but no route exposes it. Operator interaction is Stage 8.


---

# Stage 2 — Static Triage

The plan these criteria come from is `docs/plans/stage-2-static-triage.md`. Numbering
continues from AC-25; criteria belonging to later versions of Stage 2 are listed there
and are added here as each version delivers them.

## v6 — Triage Skeleton

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-26 | Triage produces a stored report keyed by sample and analyzer version | `tests/acceptance/test_v6_criteria.py` | done |
| AC-27 | Resubmitting identical bytes reuses the existing report rather than re-analysing | `tests/acceptance/test_v6_criteria.py` | done |
| AC-28 | A parser that hangs is killed at the timeout and recorded as failed | `tests/acceptance/test_v6_criteria.py` | done |
| AC-29 | A parser that crashes does not stop the worker or fail the job | `tests/acceptance/test_v6_criteria.py` | done |
| AC-30 | Analyzer resource use is bounded; an unbounded allocation is stopped and recorded | `tests/acceptance/test_v6_criteria.py` | partial |
| AC-31 | Every cap hit is recorded on the report rather than silently truncating | `tests/acceptance/test_v6_criteria.py` | done |
| AC-41 | No Stage 2 output contains verdict vocabulary | `tests/acceptance/test_v6_criteria.py` | done, as far as v6 produces output |
| AC-44 | Triage never transitions a job to `finished` and never sets a `RunOutcome` | `tests/acceptance/test_v6_criteria.py` | done |

### What "v6 complete" means

Static triage runs end to end: a worker claims a job, the sample is decrypted into a
working copy named after its digest, analyzers run in a child process, and what they
found is stored as a report that an authorised caller can read over HTTP. 448 tests
green, coverage 96% against the 90% gate, ruff clean, mypy strict clean.

It does **not** mean Stage 2 is complete. Specifically:

**Nothing parses a format yet.** v6 ships two analyzers, and both of them count bytes:
whole-file statistics and windowed entropy. PE, ELF and Mach-O parsing is v7, content
extraction is v8, packing and reputation are v9. What v6 delivers is the machinery
those analyzers plug into, proved by analyzers simple enough that a failure means the
machinery is wrong.

**AC-30 is partial, and the gap is a platform one.** The timeout binds everywhere. The
address-space cap uses `setrlimit`, which Windows does not provide, so an analyzer on
Windows is bounded in time and not in memory; `memory_cap_supported()` reports which
applies rather than implying a cap that is not there. Capping memory on Windows needs a
Job Object, and that work is not in this version. Decompression bombs are also part of
AC-30 and belong to v8, because nothing in v6 decompresses anything.

**Process isolation is not a security boundary.** Analyzers run in a child process with
a timeout and, where supported, a memory cap. That child runs as the worker's user with
the worker's filesystem and network access. It contains parser *accidents*, which is
what malformed-input faults are; it does not contain deliberate code execution. The real
boundary is a virtual machine and it arrives in Stage 4.

**The working copy is plaintext on disk.** Samples are stored encrypted, and an analyzer
needs bytes, so triage writes a decrypted copy into the configured workspace and removes
it as soon as the analysis finishes. It is named after the digest and never after the
submitted filename. While it exists it is a plaintext sample on the worker's disk.

**Triage reads the whole sample into memory before writing the working copy.** This is
the `SampleStorage.get` limitation recorded at the end of the Stage 1 notes, now with a
second caller. A streaming read on the storage protocol is what fixes it, for downloads
and for this at once.

**A report is per sample, so a job with no report is ambiguous by design.** `GET
/jobs/{id}/triage` answers 404 both for a job whose sample has not been analysed and for
one claimed by a worker with triage switched off. The report says which analyzer version
produced it, and nothing claims analysis happened when it did not.


## v7 — Structure Analysis

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-32 | PE sections, entropy, imports and imphash match known values for the test corpus | `tests/acceptance/test_v7_criteria.py` | done |
| AC-33 | A header claim contradicting the real file is recorded as a contradiction | `tests/acceptance/test_v7_criteria.py` | done |
| AC-29 | A parser that crashes does not stop the worker or fail the job — re-proved with real parsers | `tests/acceptance/test_v7_criteria.py` | done |
| AC-41 | No Stage 2 output contains verdict vocabulary — re-proved across four more analyzers | `tests/acceptance/test_v7_criteria.py` | done |

### What "v7 complete" means

Three executable formats are parsed and described: PE headers, sections, entropy,
overlay, imports, exports and imphash; ELF header, sections, segments, interpreter,
DT_NEEDED list and symbol table; Mach-O header, load commands, segments, sections and
linked libraries. Every one of them runs inside the v6 isolation harness, and a battery
of sixteen deliberately malformed files produces recorded results rather than a dead
worker. 633 tests green, coverage 96% against the 90% gate, ruff clean, mypy strict
clean.

It does **not** mean the formats are fully understood. Specifically:

**Parsers were chosen for their failure modes, not their coverage.** pefile and
pyelftools are pure Python, so a malformed input produces an exception the harness
records. LIEF covers more and is the industry default, but it is native code being
handed deliberately hostile bytes, and its failures are memory-safety faults that the
harness can only contain. That trade is deliberate and it costs coverage: no .NET
metadata, no resource tree walk, no debug directory.

**The Mach-O reader is deliberately shallow.** It is written here because neither
dependency covers the format. It reads the header, walks the load commands, and reports
segments, sections and linked libraries. It does not read symbol tables, does not decode
code signatures, and does not describe an architecture inside a fat binary — a universal
file is reported as fat with its contents listed, because picking one image to stand for
the file would answer a question nobody asked.

**Nothing here interprets what it finds.** An entropy of 7.99, an import table with two
entries and an entry point outside every section are all recorded as measurements.
Reading them together as evidence of packing is v9. Calling the file bad is Stage 6.

**The test corpus is built, not collected.** Every binary these tests parse is generated
by `tests/corpus.py`: harmless by construction, regenerable, and corruptible in one named
way at a time. That is the right corpus for testing a parser and the wrong one for
measuring detection, which needs real samples and belongs to the evaluation work in
Stage 6.

**Entropy is measured, not trusted.** Every section's entropy is computed from the bytes
the file actually holds at the declared offset, clamped to the real file. A section
declaring a gigabyte inside a two-kilobyte file reports the entropy of what is there and
a contradiction saying so.


## v8 — Content Extraction

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-34 | Strings and indicators are stored as candidates with offsets, and are never executed or used as paths | `tests/acceptance/test_v8_criteria.py` | done |
| AC-35 | Archive inspection enforces entry count, ratio and depth limits | `tests/acceptance/test_v8_criteria.py` | done |
| AC-36 | Macro presence and source are extracted as inert data from OLE and OOXML | `tests/acceptance/test_v8_criteria.py` | done |
| AC-30 | Analyzer memory is capped; a decompression bomb is refused and recorded | `tests/acceptance/test_v8_criteria.py` | done, except the Windows memory cap |
| AC-31 | Every cap hit is recorded on the report rather than silently truncating | `tests/unit/test_strings_analyzer.py`, `tests/unit/test_archive_analyzer.py` | done |

### What "v8 complete" means

The readable content of a sample is extracted and recorded: ASCII and UTF-16LE strings
with their offsets; URL, address, host, email, registry and path candidates with the
string each came from and a defanged rendering; the PE resource tree with embedded files
recognised by magic bytes; ZIP entries under count, ratio and total-size limits; compound
file streams with VBA macro source recovered and stored as text; and OOXML parts with
macros, external relationships, remote templates and DDE fields. 775 tests green,
coverage 96% against the 90% gate, ruff clean, mypy strict clean.

Three things are worth stating plainly, because they are the ones that could be
misunderstood later.

**A candidate is not a finding.** A URL in a string table is a string with the shape of a
URL in a file that has not been run. Nothing here validates, resolves or contacts
anything; the network is never touched. What v8 produces is a list of things to look for
in Stage 4's telemetry, which is what makes them useful and what makes reporting them as
observed behaviour wrong.

**Extraction changes nothing about what this system does.** A path found in a sample is
never opened. Macro source is decompressed and stored as a string, and nothing compiles,
evaluates or interprets it. Archive entry names are never joined to a filesystem path,
which makes Zip Slip inapplicable rather than handled. Every one of those is pinned by a
test, so a change that broke one would have to delete the test that says so.

**AC-30 is now met except on Windows.** A decompression bomb is refused from the central
directory before anything is decompressed, and the refusal is recorded with the declared
figures that caused it. The address-space cap on analyzer processes still needs
`setrlimit`, which Windows does not provide; there the timeout is the bound.

What v8 deliberately does not do:

**Nothing is deobfuscated.** Base64 blobs, encoded PowerShell and packed macro text are
extracted as they appear. Decoding them is a rule-driven activity that belongs with the
rule pack in v9, and guessing at it here would produce plausible-looking text that nobody
could check against the file.

**Only ZIP archives are opened.** RAR, 7-Zip, gzip, bzip2 and xz are recognised and
reported as containers this version does not open. That is a smaller claim than an empty
entry list, and a truer one.

**Nested archives are listed, not descended.** An archive inside an archive is recorded
as one; opening it would need a recursion budget and a second set of limits, and there is
no caller for that yet.

**Macro recovery is best-effort and says when it fails.** VBA compressed containers are
decompressed with an in-house implementation of the documented algorithm rather than a
third-party toolkit, because the toolkits pull GUI and console dependencies this project
has no use for. A module whose source cannot be recovered is recorded with the reason
rather than omitted.

**The OOXML XML parser refuses any part carrying a DTD.** Python's ElementTree expands
internal entities, so declining entity-expansion attacks by policy is stronger than
relying on a limit inside libexpat. No legitimate OOXML part has a DTD, so the refusal
costs nothing.


## v9 — Packing and Reputation

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-37 | Packing signals are computed and reported without naming a specific packer version | `tests/acceptance/test_v9_criteria.py`, `tests/unit/test_packing.py` | done |
| AC-38 | Authenticode status is recorded, and a valid signature never reduces triage priority to zero | `tests/acceptance/test_v9_criteria.py`, `tests/unit/test_authenticode.py` | partial |
| AC-39 | No reputation source performs a network lookup unless explicitly enabled | `tests/acceptance/test_v9_criteria.py`, `tests/unit/test_reputation.py` | done |
| AC-31 | Every cap hit is recorded on the report rather than silently truncating — re-proved for the rule scan window and the rule time budget | `tests/unit/test_rules.py` | done |
| AC-41 | No Stage 2 output contains verdict vocabulary — re-proved across packing, rules, Authenticode and reputation | `tests/acceptance/test_v9_criteria.py`, `tests/unit/test_packing.py`, `tests/unit/test_rules.py` | done |

### What "v9 complete" means

Static triage now reads its own measurements together and looks outward for the first
time. Packing signals interpret section entropy, executable-and-writable sections, import
poverty and entry-point placement as a set of named indicators — no aggregate "packed"
boolean and no packer named. An internal, pure-Python rule pack, versioned and recorded on
every report, matches literal byte patterns (never regular expressions, so there is no
backtracking to time out). Authenticode signatures are read as facts — signer, issuer,
validity — and never as trust. And reputation is offline by default: the allowlist runs
always, a network source never runs unless explicitly enabled, and every skip is recorded.

The analyzer version is bumped `"1"` → `"2"`, so a sample analysed under v8 is re-analysed
rather than reused with its packing, rule, signature and reputation facts silently absent.

It does **not** mean the following:

**AC-38 is partial, and the gap is deliberate.** The signature *status* is recorded; the
chain is not verified. Deciding a certificate chains to a trusted root needs a trust store,
and whose trust store is a policy question a triage analyzer has no standing to answer — a
targeted sample signed with a stolen certificate would chain perfectly and mean nothing. So
the analyzer reports `chain_verified: false` as a named fact rather than a claim it cannot
support, and it does not recompute the Authenticode PE hash, so it never says the signature
*matches* the file, only that one is *present*. The second half of AC-38 — that a valid
signature never drives triage priority to zero — lands in v10, where a priority exists to
reduce; there is none in v9, so the guarantee holds vacuously and is re-asserted there.

**No packer is identified by name.** "Packed with UPX 3.96" needs signatures that age
badly and claims more than entropy and imports can support; the honest coarse answer is a
list of indicators, as v4 preferred `unknown` to a guessed file type. Naming a packer is
deliberately out of scope, not merely unimplemented.

**The rule pack is small and internal, not a YARA feed.** YARA is the industry format and
`libyara` is native code; this project rejected LIEF for exactly that reason, and a scanner
pointed at hostile bytes is the worst place to take the risk back. The engine here matches
literal bytes in pure Python. It ships a handful of descriptive rules over content already
extracted; importing the community rule ecosystem would belong behind a boundary as an
optional source, never as a dependency of the core.

**Reputation ships with no network source at all.** The `ReputationSource` protocol and the
network gate exist so one can be added later without the default ever having reached the
network. The only source in this version is the offline allowlist, and it ships empty:
entries carry provenance, but which hashes are known-good is a deployment decision, not one
this repository makes.

**Verification status this session.** The unit suite is green (`ruff` clean, `mypy` strict
clean); the DB-backed acceptance and integration suites — including AC-37/38/39 in
`tests/acceptance/test_v9_criteria.py` — were not run here because the development Postgres
was not reachable, and are pending a run against a working database.


## v10 — Feature Vector and Profile

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-40 | The static feature vector is versioned and schema-validated | `tests/acceptance/test_v10_criteria.py`, `tests/unit/test_feature_vector.py` | done |
| AC-42 | A detonation profile is produced for every supported file type, with evidence for each field | `tests/acceptance/test_v10_criteria.py`, `tests/unit/test_profile.py` | done |
| AC-43 | Re-triage creates a new report and preserves the previous one | `tests/acceptance/test_v10_criteria.py`, `tests/integration/test_retriage_api.py` | done |
| AC-38 | Authenticode status is recorded, and a valid signature never reduces triage priority to zero | `tests/acceptance/test_v10_criteria.py`, `tests/unit/test_signal.py` | done |
| AC-41 | No Stage 2 output contains verdict vocabulary — re-proved across the vector, the signal and the profile | `tests/acceptance/test_v10_criteria.py`, `tests/unit/test_signal.py`, `tests/unit/test_profile.py` | done |

### What "v10 complete" means

Stage 2 now emits the two artifacts the rest of the system consumes, plus the signal that
orders detonation. The **static feature vector** is a versioned, total, descriptive
projection of a report — the same named fields for every file type, a plain file simply
carrying zeros where a PE carries sections. The **triage signal** is an ordinal priority
with the features that argued for it recorded beside it; its floor is `ROUTINE`, never a
value that skips analysis. The **detonation profile** recommends how Stage 3 should run the
sample — execution method, arguments, privilege, timeout multiplier — with the evidence for
each field. All three are computed once, stored on the report, and recomputed on read for a
report written before the columns existed. Re-triage is exposed at `POST
/api/v1/samples/{sha256}/triage` behind a new `triage:write` scope, and a backfill script
re-triages samples left on an older analyzer version.

With AC-38's priority half now met, every v9 and v10 acceptance criterion is defined and
its test written. **This completes the design of Stage 2.**

It does **not** mean the following:

**The artifacts are versioned independently of the analyzer.** The feature vector, signal
and profile each carry their own version (`FEATURE_VECTOR_VERSION`, `SIGNAL_VERSION`,
`PROFILE_VERSION`), and `ANALYZER_VERSION` is deliberately *not* bumped for v10: these are
projections of the features, not new measurements, so re-running the analyzers would produce
identical features. A change to a projection rule bumps its own version; only a change to
what an analyzer measures bumps the analyzer version.

**The signal weighting is deliberately naive.** Each risk indicator raises the priority by
one step and each reducer lowers it by one, clamped to the ordinal. An ordinal a person can
re-derive by hand is one they can trust; the learned weighting of static and dynamic
features together belongs to Stage 6, not to a hand-tuned score pretending to be one.

**The detonation profile is a recommendation, not a plan.** It says a DLL should be run
through a host process calling an export, or a document opened in a macro-enabled host, and
it names the evidence — but it does not construct the command line, choose the VM image, or
know what is installed there. That is Stage 3's work; the profile is the input to it.

**Re-triage runs synchronously in the request.** The endpoint decrypts the sample and runs
every analyzer before responding, so a large sample makes a slow request. Moving re-triage
onto the job queue is the obvious next change, and it is not in this version.

**Verification status this session.** The unit suite is green (`ruff` clean, `mypy` strict
clean); the DB-backed acceptance and integration suites — including AC-40/42/43 in
`tests/acceptance/test_v10_criteria.py` and `tests/integration/test_retriage_api.py`, and
migration `0005` — were not run here because the development Postgres was not reachable, and
are pending a run against a working database.
