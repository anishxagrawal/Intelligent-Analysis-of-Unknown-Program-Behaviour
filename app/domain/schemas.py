"""Request and response models.

Kept separate from the ORM models so a database change cannot silently alter
what clients receive.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, computed_field

from app.analysis.embedding import BehaviourEmbedding
from app.analysis.features import DynamicFeatureVector
from app.analysis.graph import BehaviourGraphSummary
from app.analysis.report import Finding, Verdict
from app.analysis.sequence import ActionSequenceSummary
from app.domain.enums import JobStatus, RunOutcome
from app.domain.models import AnalysisReport, Job, Sample, StaticReport
from app.filetypes.base import FileType
from app.triage.base import TriageStatus
from app.triage.profile import DetonationProfile, build_detonation_profile
from app.triage.signal import compute_signal
from app.triage.vector import StaticFeatureVector


class SampleRead(BaseModel):
    """A stored sample, addressed by content."""

    model_config = ConfigDict(from_attributes=True)

    sha256: str
    sha1: str
    md5: str
    size_bytes: int
    first_seen_at: datetime
    file_type: FileType = Field(
        description="Container format, decided from the leading bytes and never from the name.",
    )
    submission_count: int = Field(
        description="How many times these exact bytes have been submitted."
    )

    @classmethod
    def from_sample(cls, sample: Sample) -> SampleRead:
        return cls(
            sha256=sample.sha256,
            sha1=sample.sha1,
            md5=sample.md5,
            size_bytes=sample.size_bytes,
            first_seen_at=sample.first_seen_at,
            file_type=sample.file_type,
            submission_count=len(sample.jobs),
        )


class Provenance(BaseModel):
    """Which versions of this system handled a job.

    Stamped at creation, returned on every read, and never recomputed from the
    running process. A result explained months later has to be traceable to the
    code and schema that produced it, and a stamp that reflects today's
    deployment answers a different question than the one being asked.
    """

    app_version: str = Field(description="Version of the application code.")
    schema_version: str = Field(description="Version of the database schema.")
    config_version: str = Field(description="Version of the configuration contract.")


class JobRead(BaseModel):
    """A job as returned to clients.

    Sample digests are flattened onto the job. Callers polling a job want to
    know what was analysed without a second request, and the alternative - a
    nested object - would break every existing consumer of ``size_bytes``.

    ``status`` and ``run_outcome`` are separate fields rather than one merged
    value, mirroring the domain. A client asking "is this done" and a client
    asking "what did the run show" are asking different questions, and the
    second has no answer until the first is ``finished``.
    """

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    created_at: datetime
    status: JobStatus
    original_filename: str

    run_outcome: RunOutcome | None = Field(
        default=None,
        description="What the run produced. Null until the job is finished.",
    )
    attempts: int = Field(
        default=0,
        description="How many times this job has been handed to a worker.",
    )
    failure_reason: str | None = Field(
        default=None,
        description="Why the job stopped without a run outcome, when that is what happened.",
    )

    sha256: str
    sha1: str
    md5: str
    size_bytes: int
    file_type: FileType = Field(
        default=FileType.UNKNOWN,
        description="Container format of the submitted bytes.",
    )

    provenance: Provenance = Field(
        description="Versions in force when this job was created.",
    )

    @classmethod
    def from_job(cls, job: Job) -> JobRead:
        return cls(
            id=job.id,
            created_at=job.created_at,
            status=job.status,
            original_filename=job.original_filename,
            run_outcome=job.run_outcome,
            attempts=job.attempts,
            failure_reason=job.failure_reason,
            sha256=job.sample.sha256,
            sha1=job.sample.sha1,
            md5=job.sample.md5,
            size_bytes=job.sample.size_bytes,
            file_type=job.sample.file_type,
            provenance=Provenance(
                app_version=job.app_version,
                schema_version=job.schema_version,
                config_version=job.config_version,
            ),
        )


class SubmissionAccepted(BaseModel):
    """Acknowledgement that a submission was accepted for analysis.

    202 rather than 201: the job has been queued, not completed. Nothing has
    been analysed at the point this is returned.
    """

    job_id: uuid.UUID = Field(description="Identifier for polling job status.")
    status: JobStatus = Field(description="Lifecycle state at the moment of acceptance.")
    sha256: str = Field(description="Content hash of the submitted bytes.")
    file_type: FileType = Field(
        description="Container format, decided from the leading bytes and never from the name.",
    )
    duplicate: bool = Field(
        description="True when these exact bytes had already been stored.",
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def sample_url(self) -> str:
        """Where to read the sample record."""
        return f"/api/v1/samples/{self.sha256}"


class AnalyzerResultRead(BaseModel):
    """What one analyzer did, as reported to a caller.

    Present even when the analyzer failed or declined. A response listing only
    the analyzers that succeeded cannot distinguish "this analyzer broke" from
    "this analyzer was never configured", and that ambiguity is exactly what a
    reader needs resolved.
    """

    name: str
    status: str = Field(description="ok, failed or skipped.")
    reason: str | None = Field(
        default=None,
        description="Why the analyzer failed or declined. Always present unless it succeeded.",
    )
    caps_hit: list[str] = Field(
        default_factory=list,
        description="Configured limits this analyzer reached, leaving its answer partial.",
    )
    duration_ms: int = 0


class TriageReportRead(BaseModel):
    """What static triage observed about one sample.

    Descriptive only. There is no verdict field, no score and no classification:
    those need dynamic evidence that static analysis does not have, and they
    belong to Stage 6. Everything here is a measurement or a quotation.

    Strings, names and other sample-derived values inside ``features`` are
    attacker-controlled text. They are data. A client rendering them must treat
    them as such.
    """

    sha256: str
    analyzer_version: str = Field(
        description="Which build of the analysis produced this report.",
    )
    status: TriageStatus = Field(
        description="complete, partial or failed - how much of the intended analysis is here.",
    )
    created_at: datetime
    duration_ms: int
    app_version: str

    features: dict[str, dict[str, Any]] = Field(
        description="Findings, namespaced by the analyzer that produced them.",
    )
    results: list[AnalyzerResultRead] = Field(
        description="One entry per analyzer, including those that failed or declined.",
    )
    failed_analyzers: list[str] = Field(
        description="Analyzers that broke. A parse failure is itself evidence, so it is reported.",
    )
    caps_hit: list[str] = Field(
        description="Every limit reached, qualified by analyzer, so truncation is never silent.",
    )

    feature_vector: StaticFeatureVector = Field(
        description=(
            "The versioned, fixed-shape projection of this report that Stage 6 consumes. "
            "Every field is a measurement or a flag; none is a verdict."
        ),
    )
    triage_signal: dict[str, Any] = Field(
        description=(
            "An ordinal scheduling priority and the features that argued for it. "
            "A priority, never a judgement: high means 'look sooner', not 'this is bad'."
        ),
    )
    detonation_profile: DetonationProfile = Field(
        description=(
            "How Stage 3 is recommended to run this sample, with the evidence that chose "
            "each field. A recommendation the orchestrator owns and may override."
        ),
    )

    @classmethod
    def from_report(cls, report: StaticReport, *, file_type: FileType) -> TriageReportRead:
        """Build the response, deriving the vector, signal and profile on read.

        ``file_type`` comes from the sample, not the report: a report is keyed by
        content and does not carry a format. The three derived artifacts are pure
        functions of the immutable report plus that format, so they are computed
        here rather than stored - the same reason the report does not store an
        analyzer's features twice.
        """
        vector = StaticFeatureVector.from_report(report, file_type=file_type)
        signal = compute_signal(vector)
        profile = build_detonation_profile(report, file_type)
        return cls(
            sha256=report.sample_sha256,
            analyzer_version=report.analyzer_version,
            status=report.status,
            created_at=report.created_at,
            duration_ms=report.duration_ms,
            app_version=report.app_version,
            features=report.features,
            results=[AnalyzerResultRead(**entry) for entry in report.results],
            failed_analyzers=list(report.failed_analyzers),
            caps_hit=list(report.caps_hit),
            feature_vector=vector,
            triage_signal=signal.as_features(),
            detonation_profile=profile,
        )


class AnalysisReportRead(BaseModel):
    """What the Stage 6 analysis engine concluded about one run.

    This is the one response in the API that carries a judgement. It is still
    evidence-bound: every finding, and the verdict, names the events it rests on by
    their index into the run's normalised stream, so a client can show a verdict
    beside exactly what produced it. ``run_outcome`` sits next to the verdict so the
    honest pairing is visible - a ``no_activity_observed`` run with an
    ``inconclusive`` band is a run that did nothing, reported as such, never as clean.

    Sample-derived values inside the dynamic features and evidence are
    attacker-controlled text. They are data; a client rendering them must treat them
    as such.
    """

    run_id: uuid.UUID
    sample_sha256: str
    analysis_version: str = Field(
        description="Which build of the analysis engine produced this report.",
    )
    run_outcome: RunOutcome | None = Field(
        default=None,
        description="The detonation outcome this analysis was run against, if a run is known.",
    )
    created_at: datetime
    app_version: str

    events_analysed: int = Field(
        description="How many events the engine reasoned over.",
    )
    stream_truncated: bool = Field(
        description="Whether the analysed event stream was capped upstream.",
    )

    dynamic_features: DynamicFeatureVector = Field(
        description=(
            "The versioned, fixed-shape projection of the run's behaviour that detection "
            "reads. Every field is a count or a span; none is a verdict."
        ),
    )
    findings: list[Finding] = Field(
        description="What the engine matched, each with the evidence it rests on.",
    )
    verdict: Verdict = Field(
        description=(
            "The engine's conclusion: an ordinal band, a confidence, and the evidence "
            "behind it. Inconclusive is the honest floor and never a claim of cleanliness."
        ),
    )

    graph_summary: BehaviourGraphSummary | None = Field(
        default=None,
        description=(
            "The shape of the run's behaviour graph: counts per node kind, edge count, and "
            "what the caps discarded. Null on a report written before the views existed; an "
            "empty summary means the run produced no graph, which is a different thing."
        ),
    )
    sequence_summary: ActionSequenceSummary | None = Field(
        default=None,
        description=(
            "The shape of the run's action sequence: length, vocabulary, the most common "
            "n-grams and how repetitive it was. The tokens are sensor and action names only - "
            "no sample-derived text reaches this view."
        ),
    )
    embedding: BehaviourEmbedding | None = Field(
        default=None,
        description=(
            "The run's behaviour embedding - a versioned, fixed-width, unit-length vector "
            "used for similarity search. Numbers only: it carries no path, host or key."
        ),
    )

    @classmethod
    def from_row(cls, row: AnalysisReport) -> AnalysisReportRead:
        """Reconstruct the typed report from a stored row.

        The JSONB documents are validated on the way out, the same way stored events
        are on replay: a stored document that no longer fits the schema is a version
        drift worth failing on, not something to read past.
        """
        return cls(
            run_id=row.run_id,
            sample_sha256=row.sample_sha256,
            analysis_version=row.analysis_version,
            run_outcome=row.run_outcome,
            created_at=row.created_at,
            app_version=row.app_version,
            events_analysed=row.events_analysed,
            stream_truncated=row.stream_truncated,
            dynamic_features=DynamicFeatureVector.model_validate(row.dynamic_features),
            findings=[Finding.model_validate(entry) for entry in row.findings],
            verdict=Verdict.model_validate(row.verdict),
            graph_summary=(
                BehaviourGraphSummary.model_validate(row.graph_summary)
                if row.graph_summary is not None
                else None
            ),
            sequence_summary=(
                ActionSequenceSummary.model_validate(row.sequence_summary)
                if row.sequence_summary is not None
                else None
            ),
            embedding=(
                BehaviourEmbedding.model_validate(row.behaviour_embedding)
                if row.behaviour_embedding is not None
                else None
            ),
        )
