"""A simulated internet.

Malware that talks to a command server does nothing interesting when the network
is dead: it resolves a name, gets nothing, and gives up before it reveals its
protocol. A simulated internet answers instead - it resolves every name to a sink,
accepts every connection, and returns plausible responses - so the sample believes
its server is reachable and its beaconing and protocol become visible, all without
a single packet leaving the host.

Two things make it useful rather than just permissive:

**Every interaction is recorded as a network event.** Whether or not it is
answered, the attempt is telemetry - a sample that tried to reach ``evil.example``
is evidence even if we chose not to answer. Recording the attempt is the whole
point, so the events land in the shared schema alongside everything else.

**Reachability is a switch.** Answering everything is one mode; refusing while
still recording the attempt is the other. That switch is exactly the ``network``
knob the Differential Evasion Probe flips: a sample that stays silent until its
server answers wakes when this is made reachable, and the probe attributes it.

Nothing here is a verdict. Resolving a name and answering a request describe what
the sample did; whether that behaviour is harmful is Stage 6's question.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from app.telemetry.event import Event, EventSensor

if TYPE_CHECKING:  # pragma: no cover - import only needed for the type checker
    from app.detonation.base import Environment

#: Every name resolves here when the internet is reachable: a sink address the
#: real host never routes to, so an "answer" cannot become an actual connection.
DEFAULT_SINKHOLE_IP = "10.0.0.53"

#: The status a permissive HTTP responder returns - a bare, generic success, so a
#: beacon expecting *any* reply proceeds and reveals its next step.
DEFAULT_HTTP_STATUS = 200


@dataclass(frozen=True, slots=True)
class DnsAnswer:
    """The result of a name lookup: an address, or ``None`` when unreachable."""

    name: str
    address: str | None

    @property
    def resolved(self) -> bool:
        return self.address is not None


@dataclass(frozen=True, slots=True)
class HttpReply:
    """The result of an HTTP request: a status, or ``None`` when unreachable."""

    host: str
    path: str
    status: int | None

    @property
    def answered(self) -> bool:
        return self.status is not None


@dataclass(frozen=True, slots=True)
class TlsReply:
    """The result of a TLS hello: whether a certificate was served."""

    sni: str
    served: bool


class SimulatedInternet:
    """Fake DNS, HTTP and TLS that make a sample's network behaviour visible.

    Stateful in one respect only: it accumulates the events it produces and a
    monotonic timestamp, so a caller (a test now, a sensor bridge later) gets an
    ordered trace of everything the sample tried.
    """

    def __init__(
        self,
        *,
        reachable: bool = True,
        sinkhole_ip: str = DEFAULT_SINKHOLE_IP,
        http_status: int = DEFAULT_HTTP_STATUS,
    ) -> None:
        self._reachable = reachable
        self._sinkhole_ip = sinkhole_ip
        self._http_status = http_status
        self._events: list[Event] = []
        self._clock = 0.0

    @classmethod
    def for_environment(
        cls,
        environment: Environment,
        *,
        sinkhole_ip: str = DEFAULT_SINKHOLE_IP,
        http_status: int = DEFAULT_HTTP_STATUS,
    ) -> SimulatedInternet:
        """Build the internet a given run's environment supplies.

        The ``network`` knob is the switch: with it flipped, the internet answers;
        without it, the baseline, the network is dead and a beacon gets nothing.
        This is where a Differential Evasion Probe knob becomes a real, observable
        difference in what the sample can reach.
        """
        from app.detonation.base import EvasionKnob

        return cls(
            reachable=environment.has(EvasionKnob.NETWORK),
            sinkhole_ip=sinkhole_ip,
            http_status=http_status,
        )

    @property
    def reachable(self) -> bool:
        return self._reachable

    @property
    def events(self) -> list[Event]:
        """Every interaction so far, in order - the network telemetry produced."""
        return list(self._events)

    def dns(
        self, name: str, *, actor_pid: int | None = None, actor_name: str | None = None
    ) -> DnsAnswer:
        """Resolve ``name`` to the sink when reachable, or to nothing when not."""
        address = self._sinkhole_ip if self._reachable else None
        self._record(
            "dns.query",
            target=name,
            details={"answer": address},
            actor_pid=actor_pid,
            actor_name=actor_name,
        )
        return DnsAnswer(name=name, address=address)

    def http(
        self,
        method: str,
        host: str,
        path: str,
        *,
        actor_pid: int | None = None,
        actor_name: str | None = None,
    ) -> HttpReply:
        """Answer an HTTP request with a generic success, or refuse when unreachable."""
        status = self._http_status if self._reachable else None
        self._record(
            "http.request",
            target=f"{host}{path}",
            details={"method": method, "status": status},
            actor_pid=actor_pid,
            actor_name=actor_name,
        )
        return HttpReply(host=host, path=path, status=status)

    def tls(
        self, sni: str, *, actor_pid: int | None = None, actor_name: str | None = None
    ) -> TlsReply:
        """Serve a certificate for any name when reachable, or refuse when not."""
        served = self._reachable
        self._record(
            "tls.handshake",
            target=sni,
            details={"served": served},
            actor_pid=actor_pid,
            actor_name=actor_name,
        )
        return TlsReply(sni=sni, served=served)

    def _record(
        self,
        action: str,
        *,
        target: str,
        details: dict[str, object],
        actor_pid: int | None,
        actor_name: str | None,
    ) -> None:
        self._events.append(
            Event(
                sensor=EventSensor.NETWORK,
                action=action,
                ts=self._clock,
                actor_pid=actor_pid,
                actor_name=actor_name,
                target=target,
                details=details,
            )
        )
        self._clock += 0.1
