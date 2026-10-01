"""v20 - the behaviour graph.

What the graph must get right: identity (the same thing named twice is one node, two
kinds of thing sharing a string are two), evidence (every edge points at the events
that drew it), honesty about gaps (an event that drew no edge is counted, not lost),
and bounds (a sample that names a million targets produces a large graph that says it
was capped, not an exhausted process).
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.analysis.evidence import EvidenceKind
from app.analysis.graph import (
    UNKNOWN_ACTOR_LABEL,
    BehaviourGraph,
    NodeKind,
    build_behaviour_graph,
    node_id,
)
from app.telemetry.event import Event, EventSensor
from app.telemetry.synthetic import silent_trace, synthetic_trace

pytestmark = pytest.mark.unit


def _write(target: str, *, pid: int = 1000, ts: float = 0.0) -> Event:
    return Event(
        sensor=EventSensor.FILESYSTEM,
        action="file.write",
        ts=ts,
        actor_pid=pid,
        actor_name="sample.exe",
        target=target,
    )


def _node(graph: BehaviourGraph, kind: NodeKind, label: str) -> object:
    identity = node_id(kind, label)
    matches = [node for node in graph.nodes if node.id == identity]
    assert matches, f"no {kind} node for {label!r}"
    return matches[0]


def test_an_empty_run_produces_an_empty_graph() -> None:
    """A watched run that did nothing has a graph, and it is empty.

    Empty rather than absent, for the same reason the silent trace is an empty list:
    "nothing happened" and "nothing was built" must not read the same.
    """
    graph = build_behaviour_graph(silent_trace())

    assert graph.nodes == ()
    assert graph.edges == ()
    assert graph.truncated is False
    assert graph.summarise().node_count == 0


def test_every_sensor_lands_in_the_right_node_kind() -> None:
    """The four node kinds, from the five sensors, over the synthetic trace."""
    graph = build_behaviour_graph(synthetic_trace())
    summary = graph.summarise()

    # The actor and the created child.
    assert summary.process_node_count == 2
    assert summary.file_node_count == 1
    assert summary.registry_key_node_count == 1
    # A resolved name and a connected address are two hosts.
    assert summary.host_node_count == 2
    assert summary.node_count == 6


def test_a_created_child_is_named_by_its_new_pid() -> None:
    """So the child's own later events attach to the same node, not a second one."""
    graph = build_behaviour_graph(synthetic_trace(pid=1000))

    child = _node(graph, NodeKind.PROCESS, "1001/child.exe")
    assert child is not None


def test_the_same_target_named_twice_is_one_node() -> None:
    graph = build_behaviour_graph([_write("C:/a", ts=0.0), _write("C:/a", ts=1.0)])

    files = [node for node in graph.nodes if node.kind is NodeKind.FILE]
    assert len(files) == 1
    assert files[0].event_count == 2


def test_a_file_and_a_host_sharing_a_string_are_two_nodes() -> None:
    """Node identity is kind-prefixed, so the two never collapse into one."""
    events = [
        _write("example.com"),
        Event(
            sensor=EventSensor.NETWORK,
            action="dns.query",
            ts=1.0,
            actor_pid=1000,
            actor_name="sample.exe",
            target="example.com",
        ),
    ]
    graph = build_behaviour_graph(events)

    kinds = {node.kind for node in graph.nodes if node.kind is not NodeKind.PROCESS}
    assert kinds == {NodeKind.FILE, NodeKind.HOST}


def test_a_process_is_identified_by_pid_and_name_together() -> None:
    """Either alone merges two processes that are not one: pids are reused, names shared."""
    events = [_write("C:/a", pid=1000), _write("C:/b", pid=1001)]
    graph = build_behaviour_graph(events)

    processes = {node.label for node in graph.nodes if node.kind is NodeKind.PROCESS}
    assert processes == {"1000/sample.exe", "1001/sample.exe"}


def test_an_unattributed_action_gets_a_named_actor() -> None:
    """A sensor gap is visible in the graph rather than absent from it."""
    event = Event(sensor=EventSensor.FILESYSTEM, action="file.write", ts=0.0, target="C:/a")
    graph = build_behaviour_graph([event])

    assert _node(graph, NodeKind.PROCESS, UNKNOWN_ACTOR_LABEL) is not None
    assert len(graph.edges) == 1


def test_repeated_interactions_aggregate_into_one_edge() -> None:
    """The graph is the size of the behaviour, not the size of the stream."""
    graph = build_behaviour_graph([_write("C:/a", ts=float(i)) for i in range(50)])

    assert len(graph.edges) == 1
    assert graph.edges[0].observations == 50


def test_every_edge_carries_the_events_that_drew_it() -> None:
    """AC-69: an edge is explicable down to the individual events behind it."""
    graph = build_behaviour_graph(synthetic_trace())

    for edge in graph.edges:
        assert edge.evidence, f"edge {edge.action} has no evidence"
        for ref in edge.evidence:
            assert ref.kind is EvidenceKind.EVENT
            assert ref.event_index is not None


def test_edge_evidence_indices_are_the_event_positions() -> None:
    """The index cites the run's canonical stream, so no second mapping is needed."""
    events = [_write("C:/a", ts=0.0), _write("C:/b", ts=1.0), _write("C:/a", ts=2.0)]
    graph = build_behaviour_graph(events)

    by_target = {edge.target: edge for edge in graph.edges}
    assert [ref.event_index for ref in by_target[node_id(NodeKind.FILE, "C:/a")].evidence] == [0, 2]
    assert [ref.event_index for ref in by_target[node_id(NodeKind.FILE, "C:/b")].evidence] == [1]


def test_edge_evidence_is_capped_and_says_so() -> None:
    """An edge seen ten thousand times needs enough references to point at, plus a count."""
    graph = build_behaviour_graph(
        [_write("C:/a", ts=float(i)) for i in range(40)], max_evidence_per_edge=5
    )

    edge = graph.edges[0]
    assert len(edge.evidence) == 5
    assert edge.evidence_truncated is True
    assert edge.observations == 40


def test_an_event_that_names_no_target_is_counted_not_lost() -> None:
    """A syscall draws no edge, and the graph says how many such events there were."""
    graph = build_behaviour_graph(synthetic_trace())

    assert graph.events_without_edge == 1
    assert graph.summarise().events_without_edge == 1


def test_the_node_cap_bounds_the_graph_and_records_what_it_refused() -> None:
    """A run naming more targets than the cap allows produces a graph that says so."""
    events = [_write(f"C:/file{i}", ts=float(i)) for i in range(50)]
    graph = build_behaviour_graph(events, max_nodes=10)

    assert len(graph.nodes) == 10
    assert graph.nodes_dropped == 41  # 49 refused targets, minus the 8 that fit beside the actor
    assert graph.truncated is True
    assert graph.summarise().truncated is True


def test_an_edge_whose_endpoint_was_refused_counts_as_a_dropped_edge() -> None:
    """The run named the interaction; this graph could not hold it. Both facts survive."""
    events = [_write(f"C:/file{i}", ts=float(i)) for i in range(20)]
    graph = build_behaviour_graph(events, max_nodes=5)

    assert graph.edges_dropped > 0
    assert graph.events_without_edge == 0


def test_the_edge_cap_bounds_the_edge_list() -> None:
    events = [_write(f"C:/file{i}", ts=float(i)) for i in range(30)]
    graph = build_behaviour_graph(events, max_edges=7)

    assert len(graph.edges) == 7
    assert graph.edges_dropped == 23


def test_a_graph_is_frozen() -> None:
    """A built graph cannot be mutated into disagreeing with its events."""
    graph = build_behaviour_graph(synthetic_trace())

    with pytest.raises(ValidationError):
        graph.nodes = ()  # type: ignore[misc]


def test_the_summary_carries_no_sample_derived_text() -> None:
    """A stored summary must not put paths and hosts in the database per report."""
    graph = build_behaviour_graph(synthetic_trace())
    blob = str(graph.summarise().model_dump())

    assert "example.com" not in blob
    assert "readme.txt" not in blob
    assert "HKCU" not in blob


def test_a_partly_attributed_actor_is_named_by_whichever_half_the_sensor_gave() -> None:
    """Half an attribution is better than none and must not collapse into ``unattributed``."""
    name_only = Event(
        sensor=EventSensor.FILESYSTEM,
        action="file.write",
        ts=0.0,
        actor_name="sample.exe",
        target="C:/a",
    )
    pid_only = Event(
        sensor=EventSensor.FILESYSTEM,
        action="file.write",
        ts=1.0,
        actor_pid=1000,
        target="C:/b",
    )
    graph = build_behaviour_graph([name_only, pid_only])

    labels = {node.label for node in graph.nodes if node.kind is NodeKind.PROCESS}
    assert labels == {"sample.exe", "1000"}


def test_a_created_process_without_a_reported_pid_is_named_by_its_image() -> None:
    """The sensor did not say which pid; the node still exists, named by what it did say."""
    event = Event(
        sensor=EventSensor.PROCESS,
        action="process.create",
        ts=0.0,
        actor_pid=1000,
        actor_name="sample.exe",
        target="child.exe",
    )
    graph = build_behaviour_graph([event])

    assert _node(graph, NodeKind.PROCESS, "child.exe") is not None


def test_a_process_event_with_no_target_draws_no_edge() -> None:
    """A process exit names no second node, and is counted rather than dropped."""
    event = Event(
        sensor=EventSensor.PROCESS,
        action="process.exit",
        ts=0.0,
        actor_pid=1000,
        actor_name="sample.exe",
    )
    graph = build_behaviour_graph([event])

    assert graph.edges == ()
    assert graph.events_without_edge == 1
    assert len(graph.nodes) == 1
