"""A synthetic sensor harness.

The real sensors live inside the analysis VM, which does not exist yet. This
produces schema-valid event traces so the stages that consume events - collection,
feature extraction, the behaviour graph, the report - can be built and tested now,
against realistic input with known ground truth, rather than waiting on a VM.

The traces are inert: harmless placeholder behaviour that exercises all five
sensors. They describe nothing real and execute nothing; they are fixtures shaped
like telemetry, and they are deterministic so a test that asserts on them is
stable.
"""

from __future__ import annotations

from app.telemetry.event import Event, EventSensor


def synthetic_trace(
    *,
    pid: int = 1000,
    name: str = "sample.exe",
    start_ts: float = 0.0,
) -> list[Event]:
    """A small, plausible trace touching every sensor, in time order.

    One of each sensor's characteristic events - a child process, a file write, a
    persistence key, a name lookup and a connection, a raw syscall - so a consumer
    that groups or counts by sensor has something in each bucket.
    """
    return [
        Event(
            sensor=EventSensor.PROCESS,
            action="process.create",
            ts=start_ts + 0.0,
            actor_pid=pid,
            actor_name=name,
            target="child.exe",
            details={"child_pid": pid + 1},
        ),
        Event(
            sensor=EventSensor.FILESYSTEM,
            action="file.write",
            ts=start_ts + 0.1,
            actor_pid=pid,
            actor_name=name,
            target="C:/Users/analyst/AppData/Local/Temp/readme.txt",
            details={"bytes": 128},
        ),
        Event(
            sensor=EventSensor.REGISTRY,
            action="registry.set",
            ts=start_ts + 0.2,
            actor_pid=pid,
            actor_name=name,
            target="HKCU/Software/Microsoft/Windows/CurrentVersion/Run/updater",
            details={"value": "child.exe"},
        ),
        Event(
            sensor=EventSensor.NETWORK,
            action="dns.query",
            ts=start_ts + 0.3,
            actor_pid=pid,
            actor_name=name,
            target="example.com",
        ),
        Event(
            sensor=EventSensor.NETWORK,
            action="connect",
            ts=start_ts + 0.4,
            actor_pid=pid,
            actor_name=name,
            target="93.184.216.34:443",
            details={"protocol": "tls"},
        ),
        Event(
            sensor=EventSensor.SYSCALL,
            action="syscall",
            ts=start_ts + 0.5,
            actor_pid=pid,
            actor_name=name,
            details={"name": "NtOpenProcess"},
        ),
    ]


def silent_trace() -> list[Event]:
    """No events at all - what a sensor records for a run that did nothing.

    Distinct from a missing trace: an empty list is a run that was watched and
    produced nothing, which is the honest input behind ``no_activity_observed``.
    """
    return []
