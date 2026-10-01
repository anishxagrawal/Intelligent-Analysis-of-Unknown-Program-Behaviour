"""ORM models.

The central split: a *sample* is content, a *job* is a request to analyse it.
Submitting the same file twice creates two jobs referring to one sample, which
is what allows storage to be deduplicated while still recording that the file
was seen again.

Two supporting tables arrive with access control in v4. ``api_keys`` is who may
call, and ``audit_events`` is what they did - kept beside the domain tables
because they share one metadata object and therefore one migration history.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import (
    ARRAY,
    BigInteger,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.domain.enums import JobStatus, RunOutcome
from app.domain.lifecycle import validate_transition
from app.filetypes.base import FileType
from app.triage.base import TriageStatus
from app.version import APP_VERSION, CONFIG_VERSION, SCHEMA_VERSION

SHA256_LENGTH = 64
SHA1_LENGTH = 40
MD5_LENGTH = 32

#: Native PostgreSQL enum types. ``values_callable`` stores the lowercase
#: values rather than the Python member names, so what is in the database reads
#: the same as what appears in the API.
JOB_STATUS_ENUM = Enum(
    JobStatus,
    name="job_status",
    values_callable=lambda enum: [member.value for member in enum],
)
RUN_OUTCOME_ENUM = Enum(
    RunOutcome,
    name="run_outcome",
    values_callable=lambda enum: [member.value for member in enum],
)
FILE_TYPE_ENUM = Enum(
    FileType,
    name="file_type",
    values_callable=lambda enum: [member.value for member in enum],
)
TRIAGE_STATUS_ENUM = Enum(
    TriageStatus,
    name="triage_status",
    values_callable=lambda enum: [member.value for member in enum],
)


def _utc_now() -> datetime:
    """Timezone-aware current time.

    Defaulted in Python rather than by the database so behaviour is identical
    wherever a row is created, including in tests that reason about ordering.
    """
    return datetime.now(UTC)


class Sample(Base):
    """One distinct piece of content, identified by its SHA-256 digest.

    The digest is the primary key. Content addressing means the same bytes are
    always the same row, so a duplicate submission is a lookup rather than an
    insert, and a stored object left behind by a failed transaction is adopted
    by the next submission of those bytes rather than duplicated.

    SHA-1 and MD5 are recorded for lookup against external corpora and feeds,
    which are still largely indexed by them. Neither is trusted to establish
    identity here.
    """

    __tablename__ = "samples"

    sha256: Mapped[str] = mapped_column(String(SHA256_LENGTH), primary_key=True)
    sha1: Mapped[str] = mapped_column(String(SHA1_LENGTH), nullable=False, index=True)
    md5: Mapped[str] = mapped_column(String(MD5_LENGTH), nullable=False, index=True)

    # BigInteger: a 32-bit column tops out at 2 GB, which is a limit worth not
    # discovering later.
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)

    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )

    #: Container format, decided from the leading bytes and never from the
    #: submitted name. ``unknown`` is a real answer rather than a null, so
    #: "nothing recognised this" stays distinct from "detection never ran".
    #: It belongs to the sample rather than the job because it is a property of
    #: the content, which does not change when the file is renamed.
    file_type: Mapped[FileType] = mapped_column(
        FILE_TYPE_ENUM, default=FileType.UNKNOWN, nullable=False, index=True
    )

    jobs: Mapped[list[Job]] = relationship(back_populates="sample", lazy="selectin")

    def __repr__(self) -> str:
        return f"<Sample sha256={self.sha256[:12]}... size={self.size_bytes}>"


class Job(Base):
    """One request to analyse one sample.

    ``original_filename`` lives here rather than on Sample because it belongs to
    the submission, not the content: the same bytes may arrive as
    ``invoice.exe`` one day and ``update.exe`` the next, and that difference is
    itself evidence.

    The lease columns - ``claimed_by`` and ``lease_expires_at`` - are what makes
    handing work to a worker survivable. A worker that dies mid-run cannot say
    so, so ownership is granted for a limited time and must be renewed. When it
    is not renewed the reaper takes the job back. Without that, one crashed
    worker quietly loses a submission forever.
    """

    __tablename__ = "jobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    status: Mapped[JobStatus] = mapped_column(
        JOB_STATUS_ENUM, default=JobStatus.QUEUED, nullable=False, index=True
    )
    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)

    # -- Run result ------------------------------------------------------
    #
    # Null until the job finishes, and never null once it has. The pairing is
    # enforced in :func:`app.domain.lifecycle.validate_transition` rather than
    # by a database constraint, because the rule is about the transition, not
    # about any single row state.
    run_outcome: Mapped[RunOutcome | None] = mapped_column(
        RUN_OUTCOME_ENUM, nullable=True, index=True
    )

    # -- Lease -----------------------------------------------------------
    claimed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    # Counts attempts that were *given out*, not attempts that succeeded. A job
    # reclaimed three times has been attempted three times, however far each got.
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    #: Why a job stopped without a run outcome: lease exhaustion, or an operator
    #: cancelling it. Free text, because it is read by people rather than
    #: branched on by code.
    failure_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)

    # -- Provenance ------------------------------------------------------
    #
    # Stamped when the job is created and never updated. The point is to be able
    # to ask, about a result produced months ago, which code and which schema
    # produced it - so these record the versions in force at the moment of
    # submission, not the versions running when somebody reads the row.
    app_version: Mapped[str] = mapped_column(String(32), default=APP_VERSION, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), default=SCHEMA_VERSION, nullable=False)
    config_version: Mapped[str] = mapped_column(String(32), default=CONFIG_VERSION, nullable=False)

    sample_sha256: Mapped[str] = mapped_column(
        String(SHA256_LENGTH),
        ForeignKey("samples.sha256", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    sample: Mapped[Sample] = relationship(back_populates="jobs", lazy="joined")

    # -- Lifecycle -------------------------------------------------------

    @property
    def lease_expired(self) -> bool:
        """Whether ownership of this job has lapsed.

        A job with no lease has not lapsed; it is simply not held by anyone.
        """
        if self.lease_expires_at is None:
            return False
        return self.lease_expires_at <= _utc_now()

    def transition_to(
        self,
        target: JobStatus,
        *,
        run_outcome: RunOutcome | None = None,
        failure_reason: str | None = None,
    ) -> None:
        """Move to ``target``, or raise and change nothing.

        Validation runs first and mutation second, so a rejected transition
        leaves the object untouched and there is nothing for a later flush to
        persist. That ordering is the entire safety property.
        """
        validate_transition(self.status, target, run_outcome=run_outcome)

        now = _utc_now()
        if target is JobStatus.RUNNING:
            self.started_at = now
        elif target is JobStatus.FINISHED:
            self.finished_at = now
            self.run_outcome = run_outcome
            self.release_lease()
        elif target is JobStatus.CANCELLED:
            self.finished_at = now
            self.release_lease()
        elif target is JobStatus.QUEUED:
            # Returning to the queue drops ownership and the timestamps of the
            # attempt that failed. ``attempts`` deliberately survives, because
            # it is the record of how many times this has happened.
            self.release_lease()
            self.started_at = None

        if failure_reason is not None:
            self.failure_reason = failure_reason

        self.status = target

    def grant_lease(self, worker_id: str, lease_seconds: int) -> None:
        """Record that ``worker_id`` owns this job for the next ``lease_seconds``."""
        now = _utc_now()
        self.claimed_by = worker_id
        self.claimed_at = now
        self.lease_expires_at = now + timedelta(seconds=lease_seconds)

    def release_lease(self) -> None:
        """Drop ownership. Safe to call on a job nobody holds."""
        self.claimed_by = None
        self.claimed_at = None
        self.lease_expires_at = None

    def __repr__(self) -> str:
        return f"<Job id={self.id} status={self.status.value} file={self.original_filename!r}>"


class ApiKey(Base):
    """A credential belonging to a calling system.

    Only the hash is stored. The plaintext exists once, at creation, and is
    never recoverable - so a database dump yields no working credentials, and
    "I lost my key" is answered by issuing a new one rather than by looking the
    old one up.

    Keys are disabled rather than deleted. Audit rows point at the key that made
    each call, and deleting the key would leave the trail referring to something
    that no longer exists.
    """

    __tablename__ = "api_keys"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(128), nullable=False)

    #: SHA-256 of the token, hex. Unique because authentication is a lookup by
    #: this column, and two keys hashing alike would be a collision worth
    #: hearing about immediately.
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)

    scopes: Mapped[list[str]] = mapped_column(ARRAY(String(64)), nullable=False, default=list)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    #: Set to revoke. A key with this populated authenticates nothing.
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @property
    def is_active(self) -> bool:
        return self.disabled_at is None

    def __repr__(self) -> str:
        state = "active" if self.is_active else "disabled"
        return f"<ApiKey name={self.name!r} {state}>"


class AuditEvent(Base):
    """One thing that happened, recorded permanently.

    Append-only. Nothing in this codebase updates or deletes a row here, and
    that is the property the table exists for: an audit trail that can be edited
    answers no question worth asking. It is enforced by convention and by review
    rather than by a database rule, which is a real limitation and is stated as
    one.

    Both successes and failures are recorded. A trail containing only successes
    hides exactly the pattern worth finding - a key trying repeatedly to do
    something it is not allowed to do.

    ``api_key_id`` is nullable because the most interesting events are the ones
    where authentication failed and there is no key to point at.
    """

    __tablename__ = "audit_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )

    #: Dotted event name, for example ``submission.accepted`` or ``auth.failed``.
    #: Free-form text rather than an enum: the vocabulary will grow with every
    #: later stage, and a migration per new event name would be friction with no
    #: benefit for a column nothing branches on.
    event: Mapped[str] = mapped_column(String(64), nullable=False, index=True)

    #: ``allowed`` or ``denied``. Two values, so counting refusals is one query.
    outcome: Mapped[str] = mapped_column(String(16), nullable=False, index=True)

    api_key_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey("api_keys.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )

    #: The correlation id from the request that caused this, so an audit row and
    #: the log lines describing the same request can be lined up.
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    method: Mapped[str | None] = mapped_column(String(8), nullable=True)
    path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    client_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)

    #: Human-readable context. Never a credential, and never anything derived
    #: from one: a rejected key must not be recoverable from the audit trail.
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)

    def __repr__(self) -> str:
        return f"<AuditEvent {self.event} {self.outcome} at {self.occurred_at}>"


class StaticReport(Base):
    """What static triage found out about one sample, at one analyzer version.

    Keyed by content and analyzer version rather than by job, because the
    analysis is a property of the bytes. Submitting the same file again reuses
    this row instead of repeating the work - the same argument that made storage
    content-addressed in v2 - and "re-analyse everything examined before version
    X" stays a query rather than an excavation.

    Nothing updates a row here. Re-triage inserts another one and the earlier
    report survives, so a result explained months later can be traced to exactly
    what the analyzer said at the time.

    Note what is absent: no verdict, no score, no ``is_malicious``. This table
    records what was observed. Judging it needs dynamic evidence that static
    triage does not have, and belongs to Stage 6.
    """

    __tablename__ = "static_reports"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)

    sample_sha256: Mapped[str] = mapped_column(
        String(SHA256_LENGTH),
        ForeignKey("samples.sha256", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    #: Which build of the analysis produced this. Part of the lookup key, so a
    #: report written by an older analyzer is never silently reused by a newer
    #: one - otherwise a fixed analyzer would never reach anything already in
    #: the corpus.
    analyzer_version: Mapped[str] = mapped_column(String(32), nullable=False, index=True)

    status: Mapped[TriageStatus] = mapped_column(TRIAGE_STATUS_ENUM, nullable=False, index=True)

    #: Features namespaced by analyzer name. JSONB rather than typed columns
    #: because the shape grows with every version of Stage 2; the columns beside
    #: it carry what is actually queried.
    features: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    #: One entry per analyzer: name, status, reason, duration and caps hit. This
    #: is what keeps "the analyzer broke", "the analyzer declined" and "the
    #: analyzer was never configured" three distinguishable statements.
    results: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)

    #: Denormalised out of ``results`` so the two questions asked most often -
    #: what broke, and what was truncated - are indexable rather than a JSON
    #: traversal.
    failed_analyzers: Mapped[list[str]] = mapped_column(
        ARRAY(String(64)), nullable=False, default=list
    )
    caps_hit: Mapped[list[str]] = mapped_column(ARRAY(String(128)), nullable=False, default=list)

    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )

    #: The application version in force when the analysis ran. The analyzer
    #: version says what the analysis was; this says what the surrounding system
    #: was, and the two move independently.
    app_version: Mapped[str] = mapped_column(String(32), default=APP_VERSION, nullable=False)

    sample: Mapped[Sample] = relationship(lazy="joined")

    def __repr__(self) -> str:
        return (
            f"<StaticReport sample={self.sample_sha256[:12]}... "
            f"analyzer={self.analyzer_version} status={self.status.value}>"
        )


class RunRecord(Base):
    """One detonation of one sample, and the outcome it produced.

    Keyed to the job that requested it and denormalised to the sample, so "every
    run of these bytes" is one query. Insert-only, like a triage report: a
    re-detonation is another row, and the history of what each run produced
    survives rather than being overwritten.

    Note what is absent, deliberately: no verdict, no score, no ``clean``. This
    records *what happened when the sample ran* - which of the five ``RunOutcome``
    states it reached - and nothing about whether the sample is harmful. Judging
    it is Stage 6, which needs evidence a single run does not carry. In
    particular, a run that observed nothing is ``no_activity_observed``, never
    clean: that distinction is the reason this table, and this project, exist.
    """

    __tablename__ = "run_records"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)

    job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("jobs.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    sample_sha256: Mapped[str] = mapped_column(
        String(SHA256_LENGTH),
        ForeignKey("samples.sha256", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    #: Which sandbox provider ran this, and its version. Part of provenance: a
    #: fake, a local VM and a cloud image do not observe the same things, so a
    #: run explained later must say what executed it.
    provider: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    provider_version: Mapped[str] = mapped_column(String(64), nullable=False)

    outcome: Mapped[RunOutcome] = mapped_column(RUN_OUTCOME_ENUM, nullable=False, index=True)

    #: The detonation profile applied, stored as it was at run time so the run is
    #: explicable against exactly what shaped it - not against whatever the
    #: profile rules produce today.
    profile: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    #: The clean snapshot this run started from, if the provider uses one.
    snapshot_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    #: An index of artifacts retained from the run - memory dumps, dropped files.
    #: The bytes live in storage; this records what exists, not the bytes.
    artifacts: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)

    #: Present only when the run did not reach a natural end: the launch error, or
    #: why it was cut off. Free text, read by people rather than branched on.
    failure_reason: Mapped[str | None] = mapped_column(String(512), nullable=True)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )

    app_version: Mapped[str] = mapped_column(String(32), default=APP_VERSION, nullable=False)

    def __repr__(self) -> str:
        return (
            f"<RunRecord job={self.job_id} sample={self.sample_sha256[:12]}... "
            f"outcome={self.outcome.value} provider={self.provider}>"
        )


class EvasionCampaign(Base):
    """A differential re-detonation of a sample that went silent.

    When a run reaches ``no_activity_observed``, the Differential Evasion Probe
    re-runs the sample under changed conditions, one environmental knob at a time,
    against the silent baseline. This row records what happened: which knobs were
    tried, what each produced, and - the answer the probe exists to give - which
    of them woke the sample up. That last set is "what the sample was checking
    for".

    It is a *measurement*, not a verdict, and it never rewrites the parent run's
    outcome. A sample that woke under a faked user is still recorded as having done
    nothing in the plain sandbox; the campaign says how likely that silence was a
    sample hiding, and from what. Turning this into a calibrated evasion signal is
    Stage 6 (v22b); this records the evidence it will calibrate.
    """

    __tablename__ = "evasion_campaigns"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)

    #: The silent run this campaign investigates. One campaign per silent run.
    parent_run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("run_records.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    sample_sha256: Mapped[str] = mapped_column(
        String(SHA256_LENGTH),
        ForeignKey("samples.sha256", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    #: The knobs varied, one per child run, in the order they were tried.
    knobs_tried: Mapped[list[str]] = mapped_column(
        ARRAY(String(32)), nullable=False, default=list
    )

    #: One entry per child run: the knob flipped, the outcome, and whether the
    #: sample showed activity under it. The per-knob delta the probe measures.
    results: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)

    #: The knobs whose flip induced behaviour - the trigger profile, in raw form.
    #: Empty means the sample stayed silent under every change: genuinely inert, as
    #: far as these knobs can tell.
    woke_under: Mapped[list[str]] = mapped_column(
        ARRAY(String(32)), nullable=False, default=list
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    app_version: Mapped[str] = mapped_column(String(32), default=APP_VERSION, nullable=False)

    def __repr__(self) -> str:
        return (
            f"<EvasionCampaign sample={self.sample_sha256[:12]}... "
            f"tried={len(self.knobs_tried)} woke_under={self.woke_under}>"
        )


class TelemetryTrace(Base):
    """One run's normalised event stream, kept so analysis can be replayed.

    This is what makes detonation and analysis independent. A run is expensive and
    VM-bound; analysing it is cheap and repeatable. Because the normalised events
    are retained here, a new rule pack or model can be run over every historical
    run without touching a virtual machine again - the replay the whole pipeline is
    built around.

    Insert-only and keyed to the run that produced it. The events are stored as the
    normalised stream, with the counts that say whether it was collapsed or capped,
    so a replay reads exactly what a live analysis would have and knows if the
    stream was truncated.
    """

    __tablename__ = "telemetry_traces"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)

    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("run_records.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    sample_sha256: Mapped[str] = mapped_column(
        String(SHA256_LENGTH),
        ForeignKey("samples.sha256", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    #: Which event schema these were recorded under, so a replay knows whether it
    #: understands them rather than misreading a stream from an older schema.
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)

    #: The normalised event stream, ordered and deduplicated, one JSON object per
    #: event. A per-run document rather than typed per-event rows: replay reads a
    #: whole run at a time, and typed columns for querying single events are a later
    #: refinement once there is a query to shape them.
    events: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)

    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    #: What normalisation cost, kept so a replay can tell a whole stream from a
    #: collapsed or capped one rather than trusting it silently.
    duplicates_removed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dropped: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    truncated: Mapped[bool] = mapped_column(default=False, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    app_version: Mapped[str] = mapped_column(String(32), default=APP_VERSION, nullable=False)

    def __repr__(self) -> str:
        return (
            f"<TelemetryTrace run={self.run_id} sample={self.sample_sha256[:12]}... "
            f"events={self.event_count} truncated={self.truncated}>"
        )


class AnalysisReport(Base):
    """What the Stage 6 analysis engine concluded about one run.

    Keyed to the run that produced the telemetry and to the analysis version that
    reasoned over it, insert-only like a triage report and a telemetry trace: a
    re-analysis on a newer engine inserts another row and the earlier conclusion
    survives, so a verdict explained months later can be traced to exactly what the
    engine said at the time.

    This is the one table in the schema that records a *judgement*. Every stage
    before it is deliberately descriptive; here the verdict finally appears - a band
    and a confidence - but never on its own: ``findings`` and the verdict's evidence
    carry the identifiers of the events they rest on, so a stored verdict is always
    decomposable into what produced it. A verdict with nothing behind it is not
    representable upstream and is not stored here.

    ``run_outcome`` is carried beside the verdict so the two are read together. A
    ``no_activity_observed`` run whose verdict band is ``inconclusive`` is the honest
    pairing this project is built around: silence is recorded, and it is never
    dressed up as a clean result.
    """

    __tablename__ = "analysis_reports"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)

    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("run_records.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    sample_sha256: Mapped[str] = mapped_column(
        String(SHA256_LENGTH),
        ForeignKey("samples.sha256", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    #: Which build of the analysis engine produced this. Part of the lookup key, so
    #: a report written by an older engine is never silently reused by a newer one -
    #: the same argument that keys a triage report by analyzer version.
    analysis_version: Mapped[str] = mapped_column(String(32), nullable=False, index=True)

    #: The detonation outcome this analysis was run against, kept so the verdict is
    #: read beside the outcome that produced its events. Nullable because an analysis
    #: can be replayed over a bare event stream with no run record to hand.
    run_outcome: Mapped[RunOutcome | None] = mapped_column(
        RUN_OUTCOME_ENUM, nullable=True, index=True
    )

    #: The dynamic feature vector, as a JSON document. Versioned inside the document
    #: so a consumer keys its columns to the schema it was built under.
    dynamic_features: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    #: One entry per finding: the rule, its summary, and the evidence references it
    #: rests on. Never empty per finding - an unsupported finding cannot be built.
    findings: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)

    #: The verdict document: band, confidence, and the evidence rolled up from the
    #: findings. The one judgement in the schema, stored whole.
    verdict: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    #: The verdict band, denormalised out of ``verdict`` so "which runs were raised
    #: above inconclusive" is an indexable query rather than a JSON traversal. Stored
    #: as the band's lowercase name for the same readability reason the enums are.
    verdict_band: Mapped[str] = mapped_column(String(32), nullable=False, index=True)

    #: The shape of the run's behaviour graph and action sequence - counts, widths and
    #: what the caps discarded. Summaries rather than the views themselves: both are
    #: exactly rebuildable from the retained events, and storing a full graph per report
    #: would copy thousands of sample-derived paths and hosts into this table.
    #:
    #: Nullable because a report written by the v19 engine has neither. A default would
    #: be worse than a null here: an empty summary and an unbuilt one would then read
    #: the same, and "the graph was empty" is a fact about the run while "there is no
    #: graph" is a fact about the engine.
    graph_summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    sequence_summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    #: The behaviour embedding, stored whole - it is a short list of floats, and the
    #: similarity index is keyed to exactly these numbers, so recomputing it later from
    #: a different build would silently change what a stored neighbour meant. Carries
    #: its own version inside the document, like every other vector here.
    behaviour_embedding: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    #: How many events the engine reasoned over, and whether that stream was capped
    #: upstream - so a stored verdict says whether it saw the whole run.
    events_analysed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    stream_truncated: Mapped[bool] = mapped_column(default=False, nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, nullable=False, index=True
    )
    app_version: Mapped[str] = mapped_column(String(32), default=APP_VERSION, nullable=False)

    def __repr__(self) -> str:
        return (
            f"<AnalysisReport run={self.run_id} sample={self.sample_sha256[:12]}... "
            f"version={self.analysis_version} band={self.verdict_band}>"
        )
