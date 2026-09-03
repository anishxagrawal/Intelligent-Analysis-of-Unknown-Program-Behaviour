"""v15 - the simulated internet.

The simulated internet exists to make a sample's network behaviour visible: it
answers so a beacon proceeds, and it records every attempt as a network event so
the behaviour is captured either way. The tests hold both halves - answering when
reachable, refusing-but-recording when not - and that what it emits is schema-valid
network telemetry.
"""

from __future__ import annotations

import pytest

from app.environment.internet import DEFAULT_SINKHOLE_IP, SimulatedInternet
from app.telemetry.event import EventSensor

pytestmark = pytest.mark.unit


class TestReachable:
    def test_dns_resolves_every_name_to_the_sink(self) -> None:
        net = SimulatedInternet()
        answer = net.dns("evil.example")
        assert answer.resolved
        assert answer.address == DEFAULT_SINKHOLE_IP

    def test_http_answers_with_a_generic_success(self) -> None:
        net = SimulatedInternet()
        reply = net.http("POST", "evil.example", "/gate.php")
        assert reply.answered
        assert reply.status == 200

    def test_tls_serves_a_certificate_for_any_name(self) -> None:
        net = SimulatedInternet()
        assert net.tls("evil.example").served is True


class TestUnreachable:
    def test_nothing_is_answered_but_the_attempt_is_recorded(self) -> None:
        net = SimulatedInternet(reachable=False)

        dns = net.dns("evil.example")
        http = net.http("GET", "evil.example", "/")
        tls = net.tls("evil.example")

        assert not dns.resolved
        assert not http.answered
        assert not tls.served
        # The attempts are still visible - a refused beacon is evidence.
        assert len(net.events) == 3
        assert [e.target for e in net.events] == ["evil.example", "evil.example/", "evil.example"]


class TestTelemetry:
    def test_every_interaction_is_a_network_event(self) -> None:
        net = SimulatedInternet()
        net.dns("a.example", actor_pid=1000, actor_name="sample.exe")
        net.http("GET", "a.example", "/", actor_pid=1000)
        net.tls("a.example")

        events = net.events
        assert [e.action for e in events] == ["dns.query", "http.request", "tls.handshake"]
        assert all(e.sensor is EventSensor.NETWORK for e in events)
        assert events[0].actor_name == "sample.exe"

    def test_events_are_in_time_order(self) -> None:
        net = SimulatedInternet()
        net.dns("a.example")
        net.dns("b.example")
        timestamps = [e.ts for e in net.events]
        assert timestamps == sorted(timestamps)
        assert timestamps[0] != timestamps[1]

    def test_the_dns_answer_is_recorded_in_the_event(self) -> None:
        net = SimulatedInternet()
        net.dns("a.example")
        assert net.events[0].details["answer"] == DEFAULT_SINKHOLE_IP
