"""The dynamic feature vector: one stable, versioned projection of a run's events.

This is the behavioural counterpart to the static feature vector in
:mod:`app.triage.vector`, and it is a contract for the same reason: Stage 6
concatenates the two and learns over the result, so a field name here and its
meaning outlive any single sensor or detection layer. The raw event stream is
free-form in its ``details``; this is the deliberately narrow, explicitly named
projection of it that downstream code is allowed to depend on.

The three properties that make it a contract rather than a convenience are the
ones that already guard the static vector and the event schema:

**It is versioned from the first commit.** ``DYNAMIC_FEATURE_VECTOR_VERSION``
changes whenever a field's meaning changes, so a stored or transmitted vector
always carries the schema it was built under. A model trained on version 1 can
refuse a version 2 vector rather than silently mixing two meanings of a column.

**It is total.** Every field is always present, at a defined default, whatever the
run contained. A run that touched only the filesystem sensor and a run that
beaconed across the world produce the same shape; the quiet one simply has zeros
where the other has counts. A silent run - the honest input behind
``no_activity_observed`` - produces the all-zero vector, not a missing one, so a
consumer never has to distinguish "no events" from "no vector".

**It is descriptive.** Every field is a count, a distinct-count or a span drawn
from what the sensors observed. There is no verdict, no score and no flag that a
reader could mistake for one. The vector is an *input* to the detection layers
that judge; collapsing the measurement and the judgement into one type is how a
description quietly becomes a verdict, and the whole of Stage 6's care is spent
keeping them apart.

Unlike the static vector, this carries no identity field. A static vector
summarises a *report*, which is keyed by content; a dynamic vector summarises a
*list of events*, which is not. Run identity lives on the ``AnalysisReport`` that
holds the vector, so the projection stays a pure function of the event stream and
is testable without a run.
"""

from __future__ import annotations

from collections.abc import Iterable

from pydantic import BaseModel, Field

from app.telemetry.event import Event, EventSensor

#: Schema version of the vector below. Bump it whenever a field is added, removed,
#: or changes meaning - never silently, because a consumer keys its columns to it.
DYNAMIC_FEATURE_VECTOR_VERSION = "1"


class DynamicFeatureVector(BaseModel):
    """A fixed, versioned projection of a run's events into named features.

    Frozen so a built vector cannot be mutated into disagreeing with the events it
    came from. Total by construction: a run that produced nothing yields this same
    shape with every count at zero.
    """

    model_config = {"frozen": True}

    dynamic_feature_vector_version: str = Field(
        default=DYNAMIC_FEATURE_VECTOR_VERSION,
        description="Schema version this vector was built under.",
    )

    # -- Whole-run --------------------------------------------------------
    event_count: int = 0
    #: Seconds between the first and last event. Zero for an empty or single-event
    #: run. Relative, like the event timestamps it is computed from.
    duration: float = 0.0
    distinct_actions: int = 0

    # -- Per sensor (all five always present, zero when a sensor saw nothing) --
    process_event_count: int = 0
    filesystem_event_count: int = 0
    registry_event_count: int = 0
    network_event_count: int = 0
    syscall_event_count: int = 0

    # -- Behavioural aggregates -------------------------------------------
    #: Processes created during the run - the process sensor's ``process.create``.
    process_created_count: int = 0
    #: Distinct paths written by the filesystem sensor. Distinct, not total, so a
    #: loop rewriting one file is one, and a run touching a thousand paths is a
    #: thousand - the shape a mass-write pattern shows up in.
    distinct_files_written: int = 0
    #: Distinct registry keys set - the shape persistence shows up in.
    distinct_registry_keys_set: int = 0
    #: Distinct hosts and addresses the network sensor named, across queries and
    #: connections.
    distinct_hosts_contacted: int = 0
    dns_query_count: int = 0
    network_connection_count: int = 0
    syscall_count: int = 0


def build_dynamic_feature_vector(events: Iterable[Event]) -> DynamicFeatureVector:
    """Project an event stream into the vector.

    A pure function of the events, so it is testable without a run and drops
    straight into the replay seam. Defensive by default: an unfamiliar action
    contributes to the whole-run and per-sensor counts and simply does not trip any
    of the specific behavioural aggregates, so a new sensor action never raises and
    never silently corrupts a count.
    """
    events = list(events)

    per_sensor: dict[EventSensor, int] = dict.fromkeys(EventSensor, 0)
    actions: set[str] = set()
    files_written: set[str] = set()
    registry_keys: set[str] = set()
    hosts: set[str] = set()
    process_created = dns_queries = connections = syscalls = 0
    timestamps: list[float] = []

    for event in events:
        per_sensor[event.sensor] += 1
        actions.add(event.action)
        timestamps.append(event.ts)

        if event.action == "process.create":
            process_created += 1
        elif event.action == "file.write" and event.target is not None:
            files_written.add(event.target)
        elif event.action == "registry.set" and event.target is not None:
            registry_keys.add(event.target)
        elif event.action == "dns.query":
            dns_queries += 1
            if event.target is not None:
                hosts.add(event.target)
        elif event.action == "connect":
            connections += 1
            if event.target is not None:
                hosts.add(event.target)
        elif event.sensor is EventSensor.SYSCALL:
            syscalls += 1

    return DynamicFeatureVector(
        event_count=len(events),
        duration=(max(timestamps) - min(timestamps)) if timestamps else 0.0,
        distinct_actions=len(actions),
        process_event_count=per_sensor[EventSensor.PROCESS],
        filesystem_event_count=per_sensor[EventSensor.FILESYSTEM],
        registry_event_count=per_sensor[EventSensor.REGISTRY],
        network_event_count=per_sensor[EventSensor.NETWORK],
        syscall_event_count=per_sensor[EventSensor.SYSCALL],
        process_created_count=process_created,
        distinct_files_written=len(files_written),
        distinct_registry_keys_set=len(registry_keys),
        distinct_hosts_contacted=len(hosts),
        dns_query_count=dns_queries,
        network_connection_count=connections,
        syscall_count=syscalls,
    )
