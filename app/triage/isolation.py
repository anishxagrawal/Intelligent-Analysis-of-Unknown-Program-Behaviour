"""Running analyzers where their failures cannot reach the worker.

Stage 1 hashed bytes and read a 512-byte header. Stage 2 hands attacker-supplied
bytes to format parsers, and crashes on malformed input are a well-known class
of bug in exactly that kind of code. The assumption here is therefore that every
analyzer is capable of hanging, crashing, or allocating until the machine gives
up, and that none of those may take the worker with it.

So analyzers run in a child process:

* **Timeout.** Each analyzer gets a deadline. A child that overruns it is killed.
* **Memory cap.** Where the platform supports it, the child's address space is
  limited, so an unbounded allocation dies rather than swapping the host to a
  standstill.
* **Containment.** A crash ends the child. The parent records it and carries on.

One child runs the whole batch, because starting a process costs far more than
any of these analyzers do. When one analyzer is killed the remaining ones are
handed to a fresh child, so a single stuck parser costs one analyzer rather than
the rest of the report.

**What this is not.** It is not a security boundary against deliberate code
execution. The child runs with the worker's user, filesystem access and network
access. It contains accidents - which is what parser faults are - and it is
honest about the difference. A real boundary is a virtual machine, and that is
Stage 4.
"""

from __future__ import annotations

import multiprocessing
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeAlias, cast

from app.filetypes.base import FileType
from app.logging import get_logger
from app.triage.base import Analyzer, AnalyzerResult, Findings
from app.triage.registry import AnalyzerRegistry, applies

logger = get_logger(__name__)

#: One end of the pipe between parent and child. Typed loosely on purpose: the
#: concrete class differs by platform - ``Connection`` on POSIX,
#: ``PipeConnection`` on Windows - and naming either one makes the module fail
#: to type-check on the other.
PipeEnd: TypeAlias = Any

#: Grace period between asking a child to die and killing it outright.
_KILL_GRACE_SECONDS = 2.0


@dataclass(frozen=True, slots=True)
class IsolationLimits:
    """What a single analyzer is allowed to consume.

    ``memory_bytes`` is advisory in the sense that some platforms cannot enforce
    it; see :func:`memory_cap_supported`. The timeout applies everywhere, so an
    analyzer is always bounded in time even where it cannot be bounded in
    memory.
    """

    timeout_seconds: float = 30.0
    memory_bytes: int | None = 512 << 20


def memory_cap_supported() -> bool:
    """Whether an address-space limit can be applied on this platform.

    Windows has no ``setrlimit``; capping memory there needs a Job Object, which
    is a larger piece of work than this version justifies. Reporting the
    limitation is better than implying a cap that is not there.
    """
    return sys.platform != "win32"


def run_analyzers_isolated(
    registry: AnalyzerRegistry,
    path: Path,
    file_type: FileType,
    limits: IsolationLimits,
) -> list[AnalyzerResult]:
    """Run the applicable analyzers in child processes and collect their results.

    Ordering follows registration, so two runs of one sample produce reports
    that compare equal.
    """
    selected: list[tuple[int, Analyzer]] = []
    results: dict[int, AnalyzerResult] = {}

    for index, analyzer in enumerate(registry.analyzers):
        if applies(analyzer, file_type):
            selected.append((index, analyzer))
        else:
            results[index] = AnalyzerResult.skipped(
                analyzer.name,
                f"does not apply to file type {file_type.value}",
            )

    pending = selected
    while pending:
        completed, failure = _run_batch(pending, path, limits)
        results.update(completed)

        if failure is None:
            break

        failed_index, failed_result = failure
        results[failed_index] = failed_result
        # Everything after the analyzer that brought the child down is retried
        # in a fresh one. One stuck parser costs one analyzer.
        position = [index for index, _ in pending].index(failed_index)
        pending = pending[position + 1 :]

    return [results[index] for index in sorted(results)]


def _run_batch(
    batch: list[tuple[int, Analyzer]],
    path: Path,
    limits: IsolationLimits,
) -> tuple[dict[int, AnalyzerResult], tuple[int, AnalyzerResult] | None]:
    """Run one child process over ``batch``.

    Returns the results that arrived, and - if the child stopped early - the
    index and recorded failure of the analyzer it stopped on.
    """
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    analyzers = [analyzer for _, analyzer in batch]

    process = context.Process(
        target=_child_main,
        args=(sender, analyzers, path, limits.memory_bytes),
        daemon=True,
    )
    process.start()
    # The parent must not hold the sending end open, or a dead child would never
    # produce the EOF that tells us it died.
    sender.close()

    collected: dict[int, AnalyzerResult] = {}
    try:
        for index, analyzer in batch:
            started = time.perf_counter()
            message = _receive(receiver, limits.timeout_seconds)

            if message is _TIMED_OUT:
                return collected, (
                    index,
                    AnalyzerResult.failed(
                        analyzer.name,
                        f"timed out after {limits.timeout_seconds:g}s",
                        duration_ms=_elapsed_ms(started),
                    ),
                )

            if message is _CHILD_GONE:
                exit_code = _wait_for_exit(process)
                return collected, (
                    index,
                    AnalyzerResult.failed(
                        analyzer.name,
                        f"child process ended before reporting (exit code {exit_code})",
                        duration_ms=_elapsed_ms(started),
                    ),
                )

            collected[index] = _result_from_message(analyzer.name, cast("dict[str, Any]", message))
    finally:
        receiver.close()
        _terminate(process)

    return collected, None


#: Sentinels, so "nothing arrived in time" and "the child died" stay distinct
#: from any value an analyzer could legitimately send.
_TIMED_OUT = object()
_CHILD_GONE = object()


def _receive(receiver: PipeEnd, timeout: float) -> object:
    """Wait for one message, distinguishing silence from death."""
    if not receiver.poll(timeout):
        return _TIMED_OUT
    try:
        return receiver.recv()
    except EOFError:
        return _CHILD_GONE


def _result_from_message(name: str, message: dict[str, Any]) -> AnalyzerResult:
    if message["status"] == "ok":
        return AnalyzerResult.ok(
            name,
            message["features"],
            caps_hit=message["caps_hit"],
            duration_ms=message["duration_ms"],
        )
    return AnalyzerResult.failed(name, message["reason"], duration_ms=message["duration_ms"])


def _wait_for_exit(process: multiprocessing.process.BaseProcess) -> int | None:
    process.join(_KILL_GRACE_SECONDS)
    return process.exitcode


def _terminate(process: multiprocessing.process.BaseProcess) -> None:
    """Make sure nothing is left running once the parent has stopped listening."""
    if process.is_alive():
        process.kill()
    process.join(_KILL_GRACE_SECONDS)


def _elapsed_ms(started: float) -> int:
    return int((time.perf_counter() - started) * 1000)


def _child_main(
    sender: PipeEnd,
    analyzers: list[Analyzer],
    path: Path,
    memory_bytes: int | None,
) -> None:  # pragma: no cover - runs in a child process, covered by its effects
    """Entry point of the child: run each analyzer and report as it goes.

    Reporting per analyzer rather than at the end is what lets the parent tell
    which analyzer was running when the child stopped. A single result batch
    delivered at the end would make a crash anonymous.
    """
    _apply_memory_cap(memory_bytes)

    for analyzer in analyzers:
        started = time.perf_counter()
        try:
            output = analyzer.analyze(path)
        except BaseException as exc:  # Catching everything is the point.
            sender.send(
                {
                    "status": "failed",
                    "reason": f"{type(exc).__name__}: {exc}",
                    "duration_ms": _elapsed_ms(started),
                }
            )
            continue

        if isinstance(output, Findings):
            features, caps_hit = dict(output.features), list(output.caps_hit)
        else:
            features, caps_hit = dict(output), []

        sender.send(
            {
                "status": "ok",
                "features": features,
                "caps_hit": caps_hit,
                "duration_ms": _elapsed_ms(started),
            }
        )

    sender.close()


def _apply_memory_cap(memory_bytes: int | None) -> None:  # pragma: no cover - child process
    """Limit the child's address space where the platform allows it."""
    if memory_bytes is None or not memory_cap_supported():
        return

    import resource

    # Looked up rather than imported directly: this module is type-checked on
    # Windows too, where these names do not exist.
    setrlimit = getattr(resource, "setrlimit", None)
    address_space = getattr(resource, "RLIMIT_AS", None)
    if setrlimit is None or address_space is None:
        return

    setrlimit(address_space, (memory_bytes, memory_bytes))
