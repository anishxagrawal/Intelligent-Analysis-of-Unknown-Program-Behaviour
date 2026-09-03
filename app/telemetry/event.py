"""The behavioural event - the system's most important interface.

Every sensor inside the analysis environment produces this one shape, and every
stage after collection consumes it: feature extraction, the behaviour graph, the
detection layers and the report all read events and nothing more raw. That is the
point of defining it once, at the behavioural level rather than the API level - a
process was created, a file was written, a host was resolved - so that changing
*how* the behaviour is observed replaces the producer and leaves everything
downstream untouched.

Two properties make it a contract rather than a convenience, the same two that
guard the static feature vector:

**It is versioned from the first commit.** ``EVENT_SCHEMA_VERSION`` changes when a
field's meaning changes, so stored telemetry always carries the schema it was
recorded under and a replay can refuse events it does not understand rather than
misread them.

**It is descriptive.** An event records what happened - a syscall, a write, a DNS
query - and never what it means. There is no ``suspicious`` flag and no score.
Judging the behaviour is the analysis engine's job (Stage 6); the event is the
evidence it reasons over, and evidence that pre-judges itself is not evidence.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

#: Schema version of the event below. Bump it when a field is added, removed, or
#: changes meaning - never silently, because stored telemetry and every consumer
#: key their understanding to it.
EVENT_SCHEMA_VERSION = "1"


class EventSensor(StrEnum):
    """Which sensor observed an event.

    The five the analysis environment runs, from the design. An event names its
    sensor so a consumer can select "everything the network sensor saw" without
    parsing actions, and so a gap in one sensor is visible rather than silent.
    """

    PROCESS = "process"
    FILESYSTEM = "filesystem"
    REGISTRY = "registry"
    NETWORK = "network"
    SYSCALL = "syscall"


class Event(BaseModel):
    """One thing a sensor observed during a run.

    Normalised across sensors so a process creation and a registry write have the
    same shape: who did it (``actor_*``), what it acted on (``target``), when
    (``ts``), and the sensor-specific specifics (``details``). Descriptive only -
    it says what happened, never what it means.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = Field(
        default=EVENT_SCHEMA_VERSION,
        description="Schema version this event was recorded under.",
    )
    sensor: EventSensor
    action: str = Field(
        min_length=1,
        description="What happened, dotted: process.create, file.write, dns.query, connect.",
    )
    #: Seconds since the run began. Relative rather than wall-clock so a run is
    #: orderable and comparable regardless of when or where it executed.
    ts: float = Field(ge=0.0, description="Seconds since the run started.")

    actor_pid: int | None = Field(default=None, description="Process that acted, if known.")
    actor_name: str | None = Field(default=None, description="Image name of the acting process.")
    target: str | None = Field(
        default=None,
        description="What was acted on - a path, a registry key, a host, an address.",
    )

    #: Sensor-specific specifics. Attacker-influenced text (a written path, a
    #: resolved host) lives here and is data: never a command, never a filesystem
    #: path this system opens, never rendered as a live link.
    details: dict[str, Any] = Field(default_factory=dict)
