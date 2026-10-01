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
| AC-37 | Packing signals are computed and reported without naming a specific packer version | `tests/acceptance/test_v9_criteria.py` | done |
| AC-38 | Authenticode status is recorded, and a valid signature never reduces triage priority to zero | `tests/acceptance/test_v9_criteria.py` | done |
| AC-39 | No reputation source performs a network lookup unless explicitly enabled | `tests/acceptance/test_v9_criteria.py` | done |
| AC-41 | No Stage 2 output contains verdict vocabulary — re-proved across the four analyzers most likely to breach it | `tests/acceptance/test_v9_criteria.py` | done |

### What "v9 complete" means

Four things a careless system turns into a verdict are now recorded as descriptions with
their evidence: packing signals computed from entropy, imports, section naming and
entry-point placement; matches from a versioned rule pack; the Authenticode certificate
table; and local reputation records. 908 tests green, coverage 96% against the 90% gate,
ruff clean, mypy strict clean.

The two disciplines this version is built around:

**"Packed" is a description, not a verdict.** Every commercial installer looks packed.
The analyzer reports named signals with the numbers behind each — which sections, what
entropy, how many imports — and an ordinal indication computed from a documented rule set
whose version lands on the report. It does not name a packer or a version: those need
signatures that age badly, and a wrong name is worse than none. A section really called
`UPX1` appears in the evidence as a section name, because that is what it is.

**Nothing reaches the network.** Submitting a hash to a third party tells the recipient
this system holds the sample; for a targeted sample that tells the attacker they were
caught. The guard is structural rather than procedural: a network source refuses to
perform a lookup unless it was constructed as enabled, and refuses loudly, so "nobody had
a record" and "we did not ask" can never look the same in a report.

What v9 deliberately does not do:

**The rule engine is not YARA.** YARA is the obvious choice and was declined: it is a
native library compiled into the worker, handed deliberately hostile bytes, with an
evaluation cost that is hard to bound. The engine here matches literal text and hex
patterns combined with `any`, `all` or a count, over a bounded window. There are no
regular expressions, because a pattern language with backtracking makes the timeout the
only defence against a crafted input. The cost is real and is the point of writing it
down: no external rule ecosystem, and rules that cannot express what YARA can.

**The certificate chain is not validated, and the signed digest is not verified.** Chain
validation needs a trust store, revocation data and countersignature handling; digest
verification needs the Authenticode hash, which is the image hashed with its checksum and
certificate table excluded. Both are reported as `false` with the reason beside them,
because a missing field reads as an oversight while an explicit "not checked" reads as
what it is.

**No reputation source ships.** The protocol, the offline allowlist and the network gate
are real; a feed client is not, because inventing a vendor API would be speculation. What
exists is the thing that has to be right before any feed is added.

**Packing signals cover PE only.** ELF and Mach-O carry the same information in different
places, and the signals would need re-deriving per format rather than translating.

---

## v10 — Feature Vector and Profile

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-40 | The static feature vector is versioned and schema-validated | `tests/acceptance/test_v10_criteria.py` | done |
| AC-41 | No Stage 2 output contains verdict vocabulary — re-proved across the vector, signal, profile and assembled response | `tests/acceptance/test_v10_criteria.py` | done |
| AC-42 | A detonation profile is produced for every supported file type, with evidence for each field | `tests/acceptance/test_v10_criteria.py` | done |
| AC-43 | Re-triage creates a new report and preserves the previous | `tests/acceptance/test_v10_criteria.py` | done |
| AC-44 | Triage never transitions a job to `finished` and never sets a `RunOutcome` — re-proved now that a `POST` re-run exists | `tests/acceptance/test_v10_criteria.py` | done |

### What "v10 complete" means

Stage 2 now emits the two artifacts the rest of the system depends on. The
`StaticFeatureVector` is a fixed, named, versioned projection of a report — the interface
Stage 6 concatenates with dynamic features — and it is validated by construction, so a
vector that does not fit the schema cannot exist. The `DetonationProfile` recommends how
Stage 3 should run a sample — execution method, arguments, privilege, timeout multiplier —
and attaches to every field the evidence that chose it. Between them sits the triage
signal: an ordinal scheduling priority with the features that argued for it recorded
beside it. Stage 2 is complete.

Three disciplines this version is built around:

**A feature is an input; a priority is a decision; a verdict is neither, and none of the
three appears here.** The vector measures. The signal orders a queue — high means "look
sooner", not "this is bad" — and is ordinal precisely so it cannot be read as a probability
of harm. There is no `clean`, no `malicious`, no score anywhere in the output, and a test
scans the whole assembled response to keep it that way.

**A signature never buys a skip (AC-38, completed here).** The signal's lowest priority is
`ROUTINE`, not zero. A signed or allowlisted file is common enough to wait, so its priority
is reduced — but a clamp holds the floor, because a stolen signing key and a poisoned
allowlist are exactly how a targeted sample would try to talk its way out of being run.

**The derived artifacts are computed, not stored.** The vector, signal and profile are pure
functions of an immutable report plus the sample's format, so they are derived on read
rather than written into a second place that could drift from the report they summarise —
the same reasoning that keeps an analyzer's features out of the per-analyzer result rows.

What v10 deliberately does not do:

**It does not detonate anything.** The profile is a recommendation for Stage 3, which does
not exist yet. Nothing here launches a process, and the profile's execution methods name
what an orchestrator *would* do, not what this code does.

**The feature vector is not the last word on its own fields.** It is version 1. Stage 6 will
almost certainly want features this set does not carry; adding them is a version bump, which
is the whole reason the version rides on every vector from the first commit.

**Re-triage is manual.** `POST /samples/{sha256}/triage` and the backfill script re-run
analysis on request; nothing automatically re-triages the corpus when the analyzer version
changes. Automatic re-analysis is a scheduling concern, and inventing it before there is a
scheduler would be speculation.

---

# Stage 3 — Detonation Orchestrator

The stage that runs a sample and records what happened. Criteria continue from AC-44; the plan
and the reasoning behind each version are in `docs/plans/stage-3-detonation.md`.

## v11 — Detonation lifecycle

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-45 | Every detonation run terminates in exactly one `RunOutcome` state | `tests/unit/test_fake_provider.py`, `tests/integration/test_detonation_flow.py` | done for the four single-run states; `evasion_suspected` is v12b |
| AC-46 | A fresh machine is acquired before each run and destroyed after; no run reuses a machine | `tests/unit/test_detonation_service.py` | done against the fake; real snapshot restore is v13 |
| AC-47 | A run that observes nothing is recorded `no_activity_observed`, never `completed` or clean | `tests/integration/test_detonation_flow.py` | done |
| AC-49 | Every run record carries a provenance stamp: provider, provider version, profile, timings | `tests/integration/test_detonation_flow.py` | done |

### What "v11 complete" means

The whole detonation lifecycle exists and is proven, without a hypervisor. A `DetonationService`
acquires a clean machine, applies the v10 `DetonationProfile`, runs, and — the property the stage
is built around — **destroys the machine on every path**, so no run can contaminate the next; a
unit test proves destroy runs on success, on a failure at each step, and never fires for a machine
that was never acquired. A `RunRecord` is stored for each run, keyed to the job and denormalised
to the sample, insert-only so re-detonation keeps its predecessors.

The honest-outcome rule is enforced where it is derived: `derive_outcome` maps a raw observation
to one of the five states in one place, and **a sample that launched but did nothing becomes
`no_activity_observed`, never clean** — asserted both at the mapping and at the stored record.

What v11 deliberately does not do:

**It runs nothing real.** Every provider call goes to an in-process `FakeProvider` scripted to
return a chosen result. The point of v11 is the orchestration around a provider, not a provider;
the real hypervisor implementation of the same protocol is v13.

**It does not schedule.** A worker claiming detonation jobs on the queue, timeout *enforcement*
(as opposed to recording a timed-out result the fake hands it), and the run-outcome distribution
query are v12. v11 assembles the piece a worker will drive.

**It does not enforce the profile.** The profile is applied and recorded, and its timeout
multiplier scales the budget, but a fake cannot actually launch a DLL against a chosen export.
Real execution of the profile is v13, against a real machine.

## v12 — Scheduling and outcomes

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-45 | Every detonation run terminates in exactly one `RunOutcome`, and the worker finishes the job with it | `tests/integration/test_detonation_worker.py` | done for the four single-run states; `evasion_suspected` is v12b |
| AC-47 | A run that observed nothing finishes the job as `no_activity_observed`, never `completed` or clean | `tests/integration/test_detonation_worker.py` | done |
| AC-48 | The detonation profile sets the run's timeout: the effective budget is the base times the profile multiplier | `tests/unit/test_detonation_service.py`, `tests/integration/test_detonation_worker.py` | done for the timeout; real execution of method/args/privilege is v13 |

### What "v12 complete" means

The worker runs claimed jobs on the real queue and finishes them. It is the first caller of
`complete` in the system - the triage worker deliberately never was - so the `running → finished`
transition, carrying one of the five outcomes, happens here for the first time. The run record
and the job's completion are written in a single transaction, so a finished job and the run that
finished it cannot disagree.

Two failures are kept apart, because their correct handling differs. A sample that timed out,
crashed on launch or did nothing is a fact about the sample, finished as an outcome. The worker
failing - a provider that cannot acquire a machine - is not: the job returns to the queue and is
retried until its attempts run out, with no outcome invented for a run that did not conclude. A
test holds each path.

The Gap-1 headline is a query: `outcome_counts` reports how many runs reached each of the five
states, with every state present as a key even at zero, so `no_activity_observed` is a counted
category rather than a number that quietly rounds to clean.

What v12 deliberately does not do:

**It still runs nothing real.** Timeout enforcement is modelled by the fake comparing a
configured duration to the budget and returning `timed_out`; a real provider will enforce it by
killing the machine. Wall-clock enforcement against a real run is v13.

**It does not heartbeat during a run.** One claim runs one detonation, and the lease is
configured to exceed the run budget, so a single run cannot outlive its lease. When runs grow
long enough to approach the lease, a heartbeat during the run is the next addition.

**Only one worker is wired to run.** `DetonationWorker` exists and is tested, but which worker a
deployment runs - triage, detonation, or both - is left until Stage 4 gives the two a reason to
scale apart. The plan records this as an open question rather than settling it early.

## v12b — Differential Evasion Probe

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-50 | On `no_activity_observed`, a bounded one-knob-at-a-time campaign runs; other outcomes are not probed | `tests/unit/test_evasion.py`, `tests/integration/test_evasion_probe.py` | done |
| AC-51 | A knob-gated sample wakes only under its knob; an inert sample stays silent across the grid | `tests/integration/test_evasion_probe.py` | done |
| AC-52 | Each probe child run gets its own clean machine; children never contaminate one another | `tests/integration/test_evasion_probe.py` | done |

### What "v12b complete" means

This is the project's novelty, built and tested end to end against the fake. When a run reaches
`no_activity_observed`, the Differential Evasion Probe re-runs the sample one environmental knob
at a time - clock, VM tells, fake user, network - against the silent baseline. Behaviour that
appears under a single flipped knob is attributable to that one change, so the probe records not
just *that* the sample was hiding but *what it was checking for*: the `woke_under` set on the
`EvasionCampaign`. Each child run acquires its own clean machine and the campaign is bounded by a
run cap, so the cost is paid only on silent samples and never leaks between runs.

The boundary is the point: the probe is a measurement, not a verdict, and it never rewrites the
parent run's outcome. A sample that woke under a faked user is still recorded as having done
nothing in a plain sandbox - the campaign sits beside that honest silence and explains it.

What v12b deliberately does not do:

**It does not produce a calibrated number.** `woke_under` is the raw trigger set; turning it and
the per-knob deltas into a calibrated evasion signal - honest against a labelled corpus, with a
reliability curve - is Stage 6 (v22b). Emitting a probability here, before it can be calibrated,
would be the false precision the project argues against.

**The knobs are simulated.** The fake decides activity from which knob the environment flips; a
real environment that actually accelerates a clock, masks VM artifacts, fakes a user and answers
the network is Stage 4 (v16), against a real machine. The knob *names* are fixed now so the two
cannot drift.

**It does not re-probe automatically.** A campaign runs once, when a run first goes silent.
Re-probing an old silent run under an improved knob set is a scheduling concern, deferred with a
reason rather than half-built.

## v12c — Evasion signal

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-54 | A campaign yields an ordinal evasion indication and a trigger profile naming what the sample reacted to, with no verdict vocabulary | `tests/unit/test_evasion_signal.py`, `tests/integration/test_evasion_probe.py` | done |

### What "v12c complete" means

The campaign's raw `woke_under` becomes something a person can read: an ordinal indication -
`none` to `high`, by how many knobs woke the sample - and a trigger profile that translates each
knob into what the sample was checking for. "It was waiting for a human at the keyboard and a
reachable server" is the novelty's output in plain language, derived as a pure function of the
stored campaign and versioned on its own.

It is ordinal and descriptive on purpose. It is not a probability, because an honest probability
needs a labelled corpus this project does not have yet; and it is not a verdict, because benign
software that only runs for a real user produces the same signal. The calibrated evasion
probability, with a reliability curve, is Stage 6 (v22b); v12c is the honest form until the data
to calibrate one exists.

---

# Stage 4 — Analysis Environment

The environment a sample runs in, and the sensors that observe it. Criteria continue from AC-54;
the plan is `docs/plans/stage-4-analysis-environment.md`.

## v14 — Event schema and harness

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-55 | Behavioural events conform to a single versioned, schema-validated event schema, across all five sensors, with no verdict vocabulary | `tests/unit/test_event_schema.py`, `tests/unit/test_synthetic_telemetry.py` | done |

### What "v14 complete" means

The system's most important interface exists and is fixed. `Event` is a versioned,
schema-validated behavioural record - sensor, action, timestamp relative to run start, actor,
target, and sensor-specific details - normalised so a process creation and a registry write have
the same shape. It is descriptive: it records what happened and carries no judgement, because it
is the evidence Stage 6 reasons over. A synthetic harness produces schema-valid traces across all
five sensors, so collection, feature extraction, the behaviour graph and the report can be built
and tested before a real sensor - which lives inside the analysis VM - exists. `DetonationResult`
carries events, so a run's telemetry has its final shape from the first commit.

What v14 deliberately does not do:

**No real sensor.** Events come from the synthetic harness. The in-VM agent that produces real
telemetry runs inside the untrusted VM and ships later, unverified, where a hypervisor exists.

**No durable store.** Events live on the run result in memory; the telemetry store and replay are
Stage 5. The schema is fixed now precisely so that store is a straightforward mapping.

**No simulated internet, no real knobs.** Fake DNS/HTTP/TLS responders are v15; making the DEP
knobs actually change the environment is v16. v14 is the shape those will produce.

## v15 — Simulated internet

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-56 | The simulated internet answers DNS, HTTP and TLS to make a beacon proceed, and records every interaction as a network event, answered or not | `tests/unit/test_simulated_internet.py` | done |

### What "v15 complete" means

A sample that talks to a command server does nothing revealing when the network is dead. The
simulated internet answers instead: it resolves every name to a sink the host never routes to,
accepts every connection, and returns a generic success, so a beacon proceeds and its protocol
becomes visible - without a packet leaving the host. Every interaction is recorded as a network
`Event`, whether or not it was answered, because a refused beacon is still evidence. Reachability
is a switch, and that switch is the `network` knob the Differential Evasion Probe flips.

What v15 deliberately does not do:

**It is not wired to real traffic.** The responders are exercised directly by a harness; a real
sample's packets are routed to them only inside the analysis VM, which is v16. v15 is the
responder logic and the network telemetry it produces.

**It answers, it does not judge.** Resolving a name and returning a status describe what the
sample did. Whether beaconing to `evil.example` is malicious is Stage 6's question, decided from
the events, not asserted here.

## v16 — Sensors and evasion knobs

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-57 | Each evasion knob maps to a concrete environment setting; the network knob drives the simulated internet and fake_user drives a fixed input script | `tests/unit/test_environment_knobs.py` | done |
| AC-58 | Sensor-agent output is parsed defensively: malformed lines are counted and skipped, a flood is capped and marked truncated, and collection never crashes on hostile input | `tests/unit/test_agent_output.py` | done |

### What "v16 complete" means

The DEP knobs stop being opaque flags. `EnvironmentSpec` turns a knob set into definite settings
a run records in words, and two of the four are real and tested end to end: the `network` knob
drives the v15 simulated internet - flip it and a beacon gets answers, leave it and the network is
dead - and `fake_user` drives a fixed, deterministic script of user input. The other two, `clock`
and `vm_tells`, are recorded as settings a real provider must enforce inside the guest.

The sensor agent's output is treated as what it is: hostile input. The agent runs in the same
machine as the malware, so its output crosses a trust boundary, and the parser is defensive - a
malformed line is counted and skipped rather than raised, a flood is capped and the trace says it
was truncated, and collection survives whatever the guest sends.

What v16 deliberately does not do:

**No real guest agent.** The output contract and its parser are built and tested; the agent that
actually hooks a live OS to produce those lines needs a guest to run in and ships unverified.

**No real clock or VM-artifact enforcement.** These need a hypervisor. The knobs are recorded and
the spec is explicit, but actually advancing a guest's clock or masking its VM tells is the real
provider's job (v13, unverified here). The `network` and `fake_user` knobs are the ones made real
in this environment now.

---

# Stage 5 — Data Collection and Normalisation

Turning a run's several event sources into one clean, replayable stream. Criteria continue from
AC-58; the plan is `docs/plans/stage-5-data-collection.md`.

## v17 — Normalisation

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-59 | A run's event sources are merged into one deterministically ordered, deduplicated stream, with duplicates counted rather than silently dropped | `tests/unit/test_normalise.py` | done |
| AC-60 | The normalised stream is volume-bounded; a stream over the cap records how many events were dropped and is marked truncated | `tests/unit/test_normalise.py` | done |

### What "v17 complete" means

A run produces events from several places at once - the sensor agent, the simulated internet, the
orchestrator - interleaved and sometimes double-reported. `normalise_events` merges them into one
deterministic timeline, ordered independently of which source reported first, collapses exact
duplicates while keeping the count, and bounds the volume so a chatty or hostile sample cannot
swamp the collector. Every collapse and every drop is recorded on the trace, so a reader can tell
a complete stream from one that was deduplicated or capped.

What v17 deliberately does not do:

**It does not persist.** The normalised trace is in memory; the durable store and replay are v18.
The stream's shape is fixed now so that store is a straightforward mapping.

**It does not enrich.** Context enrichment - threat-intel matches and the like - needs external
data and is deferred to its own version rather than half-built. Normalisation orders and
deduplicates; it adds no opinion.

## v18 — Telemetry store and replay

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-61 | A detonation retains its normalised trace, keyed to the run and reconstructable faithfully | `tests/integration/test_telemetry_replay.py` | done |
| AC-62 | Analysis can be replayed over a recorded run's stored events with no provider or machine involved | `tests/integration/test_telemetry_replay.py`, `tests/unit/test_replay.py` | done |

### What "v18 complete" means

A run's normalised events are retained, and a detonation stores them as it records the run, so
telemetry is kept by default. `TelemetryTrace` is insert-only, keyed to the run, and carries the
dedup and drop counts so a replay can tell a whole stream from a collapsed or capped one.

Replay is the property the store exists for: `replay_run` and `replay_sample` hand a stored run's
events to any analysis function, with no provider and no machine anywhere - a test runs a replay
from a fresh session that has never seen a sandbox. This is what decouples expensive, VM-bound
detonation from cheap, repeatable analysis: a new rule pack or model, once it exists, is run over
every historical run without re-detonating one. Stage 5 is complete.

What v18 deliberately does not do:

**No real analyses yet.** The example replay analysis is a behaviour summary; feature extraction,
the behaviour graph and detection are Stage 6. Replay is the mechanism that will let them be
applied to history the moment they land.

**One trace per run, as a document.** Events are stored as a per-run JSON document, which replay
reads whole. Typed per-event rows for querying single events across runs are a later refinement,
once there is a query to shape them.

**No queue yet.** The design puts a queue between detonation and analysis to decouple their rates;
with replay in place and analysis not yet built, that queue is deferred until there is a real
consumer to feed.


---

# Stage 6 — Analysis Engine

The plan is `docs/plans/stage-6-analysis-engine.md`. This is the stage where a verdict is finally
reached. Criteria continue from AC-62.

## v19 — Analysis skeleton and dynamic features

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-63 | Analysis over a stored run produces an `AnalysisReport` keyed by run id and analysis version, stored insert-only | `tests/acceptance/test_v19_criteria.py` | done |
| AC-64 | The analysis runs through the replay seam with no provider and no machine, over a recorded run's stored events | `tests/acceptance/test_v19_criteria.py` | done |
| AC-65 | The dynamic feature vector is versioned and total: the same shape for any run, defaults present when a sensor recorded nothing | `tests/unit/test_dynamic_features.py`, `tests/acceptance/test_v19_criteria.py` | done |
| AC-66 | Every finding, and the verdict, carries the identifiers of the events that support it; an unsupported claim cannot be represented | `tests/unit/test_analysis_report.py`, `tests/acceptance/test_v19_criteria.py` | done |
| AC-67 | A `no_activity_observed` run is never reported as clean; its analysis is `inconclusive` and carries the run outcome | `tests/unit/test_analysis_engine.py`, `tests/acceptance/test_v19_criteria.py` | done |
| AC-68 | Verdict vocabulary appears only in `app.analysis`; the descriptive stages remain clean | `tests/unit/test_verdict_quarantine.py`, `tests/acceptance/test_v19_criteria.py` | done |

### What "v19 complete" means

The analysis engine runs end to end over recorded telemetry: a stored run's events are handed
through the replay seam to `analyse`, which builds a dynamic feature vector, runs one rule, reaches
a verdict with its evidence, and stores an `AnalysisReport` an authorised caller reads at
`GET /api/v1/runs/{run_id}/analysis`. The report is keyed by run and analysis version and is
insert-only, so a re-analysis on a newer engine never overwrites what an older one concluded. The
new unit tests are green, ruff and mypy strict are clean; the DB-backed acceptance criteria are
written against the v18 fixtures and run wherever the Postgres suite runs.

This is a skeleton, and the boundary it establishes matters more than the detection it ships:

**The verdict is born here, and confined here.** Every stage before Stage 6 is descriptive, and a
test still scans their output for verdict vocabulary. `app.analysis` is the one package permitted a
judgement, and the judgement is safe by construction: a `Finding` cannot be built without evidence,
and an `EvidenceRef` names an event by its index into the run's normalised stream rather than
copying it, so a stored verdict is always decomposable into what produced it and can never drift
from it.

**Silence is still not clean.** A `no_activity_observed` run yields an `inconclusive` band with the
run outcome recorded beside it - the honest pairing the project is built around - never a benign
verdict inferred from absence.

What v19 deliberately does not do:

**One rule, not a rule pack.** The engine ships a single mass-file-write rule, chosen to be trivial
and honest, purely to exercise the path. The rule pack, the machine-learning classifier, the
anomaly and similarity layers and the MITRE mapping are v20, v21 and v22, and the verdict a single
weak rule earns is deliberately low - a confident number with one heuristic behind it is the exact
dishonesty this stage exists to avoid.

**Replay-only, no worker step.** v19 analyses stored runs on demand through replay. Wiring an
automatic analysis step onto the detonation worker waits until the detection layers make running it
every time worthwhile - the v18 queue-versus-endpoint decision, deferred again until there is a
consumer that earns it.

**No behaviour graph, sequence or embedding.** The three behaviour representations the design calls
for are v20. v19 produces the flat feature vector the later views and the classifier will be built
over.


## v20 — Behaviour representation

| ID | Requirement | Test | Status |
|---|---|---|---|
| AC-69 | The behaviour graph is derived from a run's events, with processes, files, registry keys and hosts as nodes, and every edge carries the indices of the events that drew it | `tests/unit/test_behaviour_graph.py`, `tests/acceptance/test_v20_criteria.py` | done |
| AC-70 | The action sequence preserves the observed order, is bounded, and records when a cap removed a tail | `tests/unit/test_action_sequence.py`, `tests/acceptance/test_v20_criteria.py` | done |
| AC-71 | The behaviour embedding is versioned, fixed-width and deterministic across processes: the same stored run re-analysed produces the same vector | `tests/unit/test_behaviour_embedding.py`, `tests/acceptance/test_v20_criteria.py` | done |
| AC-72 | Similarity search runs behind a protocol over an offline index, and neither the index nor a hit carries sample-derived text | `tests/unit/test_similarity_index.py`, `tests/acceptance/test_v20_criteria.py` | done |
| AC-73 | No behaviour representation contains verdict vocabulary - AC-41's check extended to the three views inside the one package permitted to judge | `tests/unit/test_verdict_quarantine.py`, `tests/acceptance/test_v20_criteria.py` | done |

### What "v20 complete" means

The three behaviour views the design calls for are built from the one event stream and carried on
the report: the graph of what acted on what, the ordered action sequence, and the fixed-width
embedding that makes two runs comparable. A similarity index sits behind a protocol with an
in-memory backend, and a run's embedding goes into it through one explicit call rather than as a
side effect of analysis. 852 unit tests green, 100% coverage of `app.analysis` under the unit suite
against the 90% gate, ruff clean, mypy strict clean across 105 files. The seven DB-backed v20
criteria are written against the v18 fixtures and run wherever the Postgres suite runs.

The disciplines this version is built around:

**A representation describes.** These three views live inside `app.analysis`, the one package
allowed to reach a verdict, which makes them the likeliest place for a judgement to enter disguised
as a description - a node kind called `suspicious_process`, an edge weight called `threat`. AC-73
scans them for the same vocabulary AC-41 scans the descriptive stages for. v20 adds no verdict
power at all: a run with a graph, a sequence and an embedding and no rule match stays
`inconclusive`, and the mass-write run earns exactly the low band and low confidence v19 gave it.

**Summaries are stored; the views are rebuilt.** The graph and the sequence are stored as counts and
widths, not as themselves, because both are exactly recoverable from the retained events and storing
them per report would copy thousands of sample-derived paths and hosts into the database. The
embedding is stored whole, because the similarity index is keyed to exactly those numbers and a
later build would recompute them differently. A null column means the engine built no view; an empty
summary means the run produced none - different facts, kept different.

**The vocabulary and the index hold no attacker text.** A sequence token is a sensor and an action,
never a path or a host: a sample that could write the vocabulary could grow it without limit and
poison what a model later learns over. The embedding is therefore numbers only, and a similarity hit
is two identifiers and a score, so the one component most likely to be replaced by a third-party
service later has no sample-derived text in it to leak.

What v20 deliberately does not do:

**No detection over the views.** Rules over the graph, a classifier over the vectors, anomaly
detection and the similarity *layer* are v21. v20 ships the representations and the index, and the
one thing it proves about similarity is that a beaconing run ranks a beaconing run above a run that
touched every sensor once.

**No approximate nearest-neighbour index, and nothing hosted.** The backend is a dictionary scanned
exhaustively: exact, with no index-build step to go stale, and fast enough for the run counts this
project will produce. It is also local, for the reason v9 refused reputation lookups - a hosted
vector database would mean shipping behavioural profiles of samples to a third party. The protocol
is the seam for when scale warrants a real backend, and this implementation is what the replacement
gets tested against.

**No embedding learned from data.** Feature hashing needs no training set and no vocabulary file,
and its collisions are the honest cost: two unrelated features can share a bucket, which is why
similarity is one input to a verdict in v21 and never proof on its own. A learned embedding needs
the labelled corpus and the evaluation methodology that v21 brings with it.

**The graph is per run, not per sample.** Comparing a sample's runs to each other - did it behave
differently the second time, under different evasion knobs - is a question the embedding makes
answerable, but the answer belongs with the calibrated evasion work in v22b rather than here.
