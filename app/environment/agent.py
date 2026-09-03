"""The in-VM sensor agent's output, and the boundary it crosses.

Inside the analysis VM, an agent watches the five sensors and emits what it sees.
That output crosses a trust boundary: the agent runs in the same machine as the
malware, so its output is attacker-influenced and must be treated as hostile
input. A crafted or corrupt line must not crash collection, and a flood of lines
must not exhaust the collector.

So the contract is deliberately dull - one JSON event per line, in the shared
schema - and the parser is defensive: a malformed line is counted and skipped, not
raised, and parsing stops at a cap and says it was truncated. What survives is a
list of valid :class:`~app.telemetry.event.Event`, and a record of what did not.

The real agent - the thing that actually hooks a guest OS and produces these lines
- is not built here: it needs a guest to run in and ships unverified. What is built
and tested here is the contract and the boundary, which is the part the rest of the
pipeline depends on.
"""

from __future__ import annotations

from dataclasses import dataclass

from pydantic import ValidationError

from app.logging import get_logger
from app.telemetry.event import Event

logger = get_logger(__name__)

#: Most events accepted from one run's agent output. The agent is untrusted, so a
#: bound is a defence rather than a tuning knob: without it, a hostile guest could
#: make the collector allocate without limit.
DEFAULT_MAX_EVENTS = 100_000


@dataclass(frozen=True, slots=True)
class AgentTrace:
    """What a parse of agent output yielded.

    ``events`` are the valid ones. ``malformed`` and ``truncated`` are recorded
    rather than hidden, because "the agent sent us garbage" and "the agent sent us
    too much" are both facts about the run worth keeping - and both are how a
    hostile guest would try to blind or drown the collector.
    """

    events: list[Event]
    malformed: int = 0
    truncated: bool = False


def render_agent_events(events: list[Event]) -> str:
    """Serialise events to the line protocol the agent emits. The inverse of parse."""
    return "\n".join(event.model_dump_json() for event in events)


def parse_agent_events(text: str, *, max_events: int = DEFAULT_MAX_EVENTS) -> AgentTrace:
    """Parse agent output defensively into events.

    One event per non-empty line. A line that is not a valid schema event is
    counted and skipped, never raised - the collector survives whatever the guest
    sends. Parsing stops at ``max_events`` and the trace says it was truncated, so
    a flood is bounded and the bound is visible.
    """
    events: list[Event] = []
    malformed = 0
    truncated = False

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if len(events) >= max_events:
            truncated = True
            break
        try:
            events.append(Event.model_validate_json(stripped))
        except ValidationError:
            malformed += 1

    if malformed:
        logger.warning("agent emitted malformed events", extra={"malformed": malformed})
    if truncated:
        logger.warning("agent output truncated at cap", extra={"max_events": max_events})

    return AgentTrace(events=events, malformed=malformed, truncated=truncated)
