"""The behaviour graph - what acted on what, as a structure rather than a list.

An event stream answers "what happened, in order". It answers "which process wrote
the file that the registry key then pointed at" only by re-reading the whole stream
with the question in mind. The graph is that second question made cheap: processes,
files, registry keys and hosts become nodes, and every observed interaction becomes
an edge between two of them.

Three properties carry over from the event schema and the feature vectors, because
this is another contract downstream code reads:

**It is versioned.** ``BEHAVIOUR_GRAPH_VERSION`` changes when a node kind, an edge
meaning or an identity rule changes, so a stored graph says which rules built it.

**It is descriptive.** A node is a thing the sensors named; an edge is an
interaction they observed. There is no weight that means concern, no flag, and no
node kind that implies intent. The detection layers (v21) read this graph and judge;
the graph itself only reports the shape.

**Every edge carries its evidence.** An edge names the indices of the events it was
built from, as :class:`~app.analysis.report.EvidenceRef` values, so a finding that
rests on a path through the graph is traceable back to the individual events that
drew it. This is the same non-drifting, content-free reference the findings use.

Two further rules shape the implementation:

**Node labels are attacker-controlled data.** A node's label is a written path, a
resolved host, a registry key - sample-derived text. It is stored and counted and
never opened, executed, or rendered as a live link, exactly as Stages 2 and 5
established.

**The graph is bounded.** A sample can emit events until something runs out of
memory, and a graph is the place that bites hardest, because distinct targets each
add a node. Node and edge counts are capped and what the caps discarded is recorded,
so a truncated graph says it is truncated rather than reading as a complete picture
of a quiet run.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum

from pydantic import BaseModel, Field

from app.analysis.evidence import EvidenceRef
from app.telemetry.event import Event, EventSensor

#: Schema version of the graph below. Bump it when a node kind is added, an identity
#: rule changes, or an edge comes to mean something different - never silently,
#: because a stored graph and every consumer key their reading to it.
BEHAVIOUR_GRAPH_VERSION = "1"

#: Most nodes and edges kept from one run. Bounds, not tuning knobs: the events
#: behind them originate from an untrusted sample, and a run touching a million
#: distinct paths must produce a large graph, not an exhausted process.
MAX_NODES = 5_000
MAX_EDGES = 20_000

#: Event indices kept per edge. An edge observed ten thousand times does not need
#: ten thousand references to be explicable; it needs enough to point at, plus the
#: honest count of how many there were. ``observations`` keeps the full number.
MAX_EVIDENCE_PER_EDGE = 20

#: Label for the acting process when a sensor reported an action with no actor. A
#: named node rather than a silently dropped edge, so the gap in the sensor's
#: reporting is visible in the graph instead of absent from it.
UNKNOWN_ACTOR_LABEL = "unattributed"


class NodeKind(StrEnum):
    """What a node is.

    The four the design names. A node kind is a category of thing the sensors can
    name, never a category of concern.
    """

    PROCESS = "process"
    FILE = "file"
    REGISTRY_KEY = "registry_key"
    HOST = "host"


class GraphNode(BaseModel):
    """One thing the run acted on, or acted with.

    ``id`` is derived from the kind and the label, so the same path named twice is
    one node, and a file and a host that happen to share a string are two.
    """

    model_config = {"frozen": True}

    id: str = Field(min_length=1)
    kind: NodeKind
    #: What the sensor called it: a path, a key, a host, an image name with its pid.
    #: Sample-derived text, held as data - never opened, executed or linked.
    label: str
    #: Index of the first event that named this node, so a node is traceable even
    #: when no edge survived the caps.
    first_event_index: int = Field(ge=0)
    #: How many events named it, as actor or as target.
    event_count: int = Field(default=1, ge=1)


class GraphEdge(BaseModel):
    """One kind of interaction observed between two nodes.

    Edges are aggregated per (source, target, action): a process writing one file a
    thousand times is one edge with a thousand observations, which is the shape a
    loop shows, and keeps the graph the size of the behaviour rather than the size
    of the stream.
    """

    model_config = {"frozen": True}

    source: str = Field(min_length=1)
    target: str = Field(min_length=1)
    #: The event action that drew it, dotted and unchanged from the event -
    #: ``file.write``, ``dns.query`` - so an edge reads as what the sensor said.
    action: str = Field(min_length=1)
    #: How many events drew this edge. The full count, even when the evidence below
    #: was capped.
    observations: int = Field(default=1, ge=1)
    #: The events this edge was built from. Non-empty by construction, and capped at
    #: :data:`MAX_EVIDENCE_PER_EDGE`.
    evidence: tuple[EvidenceRef, ...] = Field(min_length=1)
    #: Whether the evidence list above is a sample of a longer one.
    evidence_truncated: bool = False


class BehaviourGraphSummary(BaseModel):
    """The graph's shape without the graph - what a stored report carries.

    A full graph can run to thousands of nodes of sample-derived text, and storing
    one per report would put that text in the database for every run. The summary is
    counts only: no labels, no paths, no hosts. The graph itself is rebuilt from the
    retained events whenever it is needed, which is what replay is for.
    """

    model_config = {"frozen": True}

    behaviour_graph_version: str = BEHAVIOUR_GRAPH_VERSION
    node_count: int = 0
    edge_count: int = 0
    process_node_count: int = 0
    file_node_count: int = 0
    registry_key_node_count: int = 0
    host_node_count: int = 0
    distinct_edge_actions: int = 0
    #: Events that named no node pair and so drew no edge - a syscall with no
    #: target, for instance. Recorded rather than dropped quietly, because "the
    #: graph covers every event" would otherwise be assumed.
    events_without_edge: int = 0
    nodes_dropped: int = 0
    edges_dropped: int = 0
    truncated: bool = False


class BehaviourGraph(BaseModel):
    """The nodes and edges one run produced, with what the caps discarded."""

    model_config = {"frozen": True}

    behaviour_graph_version: str = BEHAVIOUR_GRAPH_VERSION
    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()
    #: Nodes and edges the caps refused. Non-zero means this graph is a part of the
    #: run's behaviour, not all of it.
    nodes_dropped: int = 0
    edges_dropped: int = 0
    events_without_edge: int = 0

    @property
    def truncated(self) -> bool:
        """Whether a cap discarded anything."""
        return self.nodes_dropped > 0 or self.edges_dropped > 0

    def summarise(self) -> BehaviourGraphSummary:
        """Project the graph into the label-free summary a report stores."""
        per_kind: dict[NodeKind, int] = dict.fromkeys(NodeKind, 0)
        for node in self.nodes:
            per_kind[node.kind] += 1

        return BehaviourGraphSummary(
            behaviour_graph_version=self.behaviour_graph_version,
            node_count=len(self.nodes),
            edge_count=len(self.edges),
            process_node_count=per_kind[NodeKind.PROCESS],
            file_node_count=per_kind[NodeKind.FILE],
            registry_key_node_count=per_kind[NodeKind.REGISTRY_KEY],
            host_node_count=per_kind[NodeKind.HOST],
            distinct_edge_actions=len({edge.action for edge in self.edges}),
            events_without_edge=self.events_without_edge,
            nodes_dropped=self.nodes_dropped,
            edges_dropped=self.edges_dropped,
            truncated=self.truncated,
        )


def node_id(kind: NodeKind, label: str) -> str:
    """The identity of a node: its kind and its label, joined.

    Kind-prefixed so a host named ``example.com`` and a file named ``example.com``
    are two nodes. The label is used verbatim rather than hashed, because a graph a
    human reads while explaining a verdict is worth more than a shorter key.
    """
    return f"{kind.value}:{label}"


def _target_kind(event: Event) -> NodeKind | None:
    """Which kind of node this event's ``target`` names, if any.

    By sensor rather than by action, so an action this build has never seen still
    lands in the right category instead of being dropped. A sensor with no notion of
    a target node - a raw syscall - returns ``None``, and the event is counted as
    drawing no edge.
    """
    match event.sensor:
        case EventSensor.FILESYSTEM:
            return NodeKind.FILE
        case EventSensor.REGISTRY:
            return NodeKind.REGISTRY_KEY
        case EventSensor.NETWORK:
            return NodeKind.HOST
        case EventSensor.PROCESS:
            return NodeKind.PROCESS
        case _:
            return None


def _actor_label(event: Event) -> str:
    """How the acting process is named.

    The pid and the image name together, because a pid is reused within a run and a
    name is shared between instances, so either alone merges two processes that are
    not one.
    """
    if event.actor_pid is None and event.actor_name is None:
        return UNKNOWN_ACTOR_LABEL
    if event.actor_pid is None:
        return str(event.actor_name)
    if event.actor_name is None:
        return str(event.actor_pid)
    return f"{event.actor_pid}/{event.actor_name}"


def _target_label(event: Event, kind: NodeKind) -> str | None:
    """How the thing acted on is named, or ``None`` when the event named nothing.

    A created process is named by its new pid when the sensor reported one, so the
    child node matches the actor node of the events that child goes on to produce.
    """
    if event.target is None:
        return None
    if kind is not NodeKind.PROCESS:
        return event.target

    child_pid = event.details.get("child_pid")
    if isinstance(child_pid, int):
        return f"{child_pid}/{event.target}"
    return event.target


class _Accumulator:
    """Mutable graph state during a single build.

    A small class rather than a pile of locals: node and edge accumulation share the
    caps, and the cap decision - admit, or count as dropped - has to be made in one
    place or the two counters disagree.
    """

    def __init__(self, *, max_nodes: int, max_edges: int, max_evidence: int) -> None:
        self._max_nodes = max_nodes
        self._max_edges = max_edges
        self._max_evidence = max_evidence

        self.nodes: dict[str, GraphNode] = {}
        #: Keyed by (source, target, action). Values are the running count and the
        #: capped evidence indices.
        self.edges: dict[tuple[str, str, str], tuple[int, list[int], bool]] = {}
        self.nodes_dropped = 0
        self.edges_dropped = 0
        self.events_without_edge = 0

    def touch_node(self, kind: NodeKind, label: str, index: int) -> str | None:
        """Record that an event named this node. ``None`` when the cap refused it."""
        identity = node_id(kind, label)
        existing = self.nodes.get(identity)
        if existing is not None:
            self.nodes[identity] = existing.model_copy(
                update={"event_count": existing.event_count + 1}
            )
            return identity

        if len(self.nodes) >= self._max_nodes:
            self.nodes_dropped += 1
            return None

        self.nodes[identity] = GraphNode(
            id=identity, kind=kind, label=label, first_event_index=index, event_count=1
        )
        return identity

    def add_edge(self, source: str, target: str, action: str, index: int) -> None:
        """Record one observation of an interaction."""
        key = (source, target, action)
        existing = self.edges.get(key)
        if existing is not None:
            observations, indices, truncated = existing
            if len(indices) < self._max_evidence:
                indices.append(index)
            else:
                truncated = True
            self.edges[key] = (observations + 1, indices, truncated)
            return

        if len(self.edges) >= self._max_edges:
            self.edges_dropped += 1
            return

        self.edges[key] = (1, [index], False)

    def build(self) -> BehaviourGraph:
        """Freeze the accumulated state into the graph."""
        edges = tuple(
            GraphEdge(
                source=source,
                target=target,
                action=action,
                observations=observations,
                evidence=tuple(EvidenceRef.event(index) for index in indices),
                evidence_truncated=truncated,
            )
            for (source, target, action), (observations, indices, truncated) in self.edges.items()
        )
        return BehaviourGraph(
            nodes=tuple(self.nodes.values()),
            edges=edges,
            nodes_dropped=self.nodes_dropped,
            edges_dropped=self.edges_dropped,
            events_without_edge=self.events_without_edge,
        )


def build_behaviour_graph(
    events: Iterable[Event],
    *,
    max_nodes: int = MAX_NODES,
    max_edges: int = MAX_EDGES,
    max_evidence_per_edge: int = MAX_EVIDENCE_PER_EDGE,
) -> BehaviourGraph:
    """Build the graph from an event stream.

    A pure function of the events, like the feature vector, so it drops straight
    into the replay seam and is testable without a run. Defensive by default: an
    event whose sensor has no target node, or whose target is absent, contributes to
    ``events_without_edge`` and raises nothing, so a new sensor action never breaks
    the build and never silently vanishes either.
    """
    accumulator = _Accumulator(
        max_nodes=max_nodes, max_edges=max_edges, max_evidence=max_evidence_per_edge
    )

    for index, event in enumerate(events):
        actor_id = accumulator.touch_node(NodeKind.PROCESS, _actor_label(event), index)

        kind = _target_kind(event)
        label = _target_label(event, kind) if kind is not None else None
        if kind is None or label is None:
            accumulator.events_without_edge += 1
            continue

        target_id = accumulator.touch_node(kind, label, index)
        if actor_id is None or target_id is None:
            # A cap refused one of the endpoints, so the edge cannot be drawn. It is
            # counted as a dropped edge rather than as an event that drew none,
            # because the run did name the interaction - this graph could not hold it.
            accumulator.edges_dropped += 1
            continue

        accumulator.add_edge(actor_id, target_id, event.action, index)

    return accumulator.build()
