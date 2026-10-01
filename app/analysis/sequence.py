"""The action sequence - the run as an ordered word, not a bag of counts.

The feature vector says a run wrote eleven files and contacted two hosts. It cannot
say the writes came *after* the download, or that the same three actions repeated
four hundred times. Order carries that, and some behaviour is only visible in it:
a dropper is a shape in sequence - create, write, execute - that counts flatten into
nothing in particular.

So this is the third view of the same events, beside the feature vector and the
graph, and it holds to the same rules. It is **versioned**
(``ACTION_SEQUENCE_VERSION``), it is **descriptive** - a token is a sensor and an
action, never a judgement - and it is **bounded**, because the stream it reads is
produced by an untrusted sample.

**The vocabulary is closed on purpose.** A token is the sensor and the dotted action
the sensor reported, and nothing from ``target`` or ``details``. Those are
sample-derived text: an attacker that can write a path can otherwise write the
vocabulary a model later learns over, growing it without limit and poisoning it on
the way. Keeping the token to the action means the sequence alphabet is the size of
the sensors' action set, whatever the sample does.

**Position is an event index.** The token at position *i* is the event at index *i*
of the run's canonical normalised stream, because tokens are emitted in order and
truncation only ever removes a tail. So a finding over the sequence cites evidence
with :meth:`~app.analysis.report.EvidenceRef.event` and needs no second mapping.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from pydantic import BaseModel, Field

from app.telemetry.event import Event

#: Schema version of the sequence below. Bump it when the token form changes - that
#: is the alphabet every sequence model downstream is trained against.
ACTION_SEQUENCE_VERSION = "1"

#: Most tokens kept from one run. A bound rather than a tuning knob, for the same
#: reason the trace itself is capped: the stream originates from a sample that can
#: emit without limit. The tail is what gets dropped, so the sequence always starts
#: where the run started.
MAX_SEQUENCE_LENGTH = 10_000

#: The n-gram widths summarised. Two and three because they are the smallest windows
#: that carry order at all, and a wider window multiplies the vocabulary faster than
#: it adds signal at this stage.
NGRAM_SIZES = (2, 3)

#: How many of the most frequent n-grams a summary keeps. The full distribution is
#: recomputable from the retained events; a stored report wants the common shapes,
#: not every window a noisy run produced.
MAX_NGRAMS_KEPT = 32

#: Separator between the sensor and the action inside a token, and between actions
#: inside an n-gram key. Chosen because neither a sensor name nor a dotted action
#: contains either character, so a token splits back apart unambiguously.
_TOKEN_SEPARATOR = "/"
_NGRAM_SEPARATOR = ">"


class ActionSequenceSummary(BaseModel):
    """The sequence's shape without the sequence - what a stored report carries.

    Tokens are already free of sample-derived text, so a summary could hold them.
    What it holds instead is length, vocabulary and the common n-grams, because the
    full sequence of a busy run is thousands of tokens that are exactly recoverable
    from the retained events, and a report is read far more often than it is mined.
    """

    model_config = {"frozen": True}

    action_sequence_version: str = ACTION_SEQUENCE_VERSION
    length: int = 0
    distinct_tokens: int = 0
    #: Tokens dropped by the length cap, and whether any were. A truncated sequence
    #: that did not say so would read as a run that simply stopped.
    tokens_dropped: int = 0
    truncated: bool = False
    #: The most frequent bigrams and trigrams, keyed ``"a>b"``, with their counts.
    #: Ordered most frequent first, then by key, so the mapping is deterministic for
    #: the same events rather than merely correct.
    top_bigrams: dict[str, int] = Field(default_factory=dict)
    top_trigrams: dict[str, int] = Field(default_factory=dict)
    #: How repetitive the run was: 1 minus distinct tokens over length, zero for an
    #: empty run. A loop scores high and a varied run scores low. A measurement of
    #: shape, not of concern - a backup tool is repetitive too.
    repetition_ratio: float = Field(default=0.0, ge=0.0, le=1.0)


class ActionSequence(BaseModel):
    """One run's actions, in the order the sensors observed them."""

    model_config = {"frozen": True}

    action_sequence_version: str = ACTION_SEQUENCE_VERSION
    #: ``sensor/action`` per event, in stream order. Position *i* is event *i*.
    tokens: tuple[str, ...] = ()
    tokens_dropped: int = 0

    @property
    def truncated(self) -> bool:
        """Whether the length cap removed a tail."""
        return self.tokens_dropped > 0

    def ngrams(self, size: int) -> Counter[str]:
        """Count the n-grams of width ``size``.

        An empty counter when the sequence is shorter than the window, which is the
        honest answer rather than a padded one.
        """
        if size < 1:
            raise ValueError("An n-gram width must be at least 1.")
        return Counter(
            _NGRAM_SEPARATOR.join(self.tokens[index : index + size])
            for index in range(len(self.tokens) - size + 1)
        )

    def summarise(self, *, keep: int = MAX_NGRAMS_KEPT) -> ActionSequenceSummary:
        """Project the sequence into the summary a report stores."""
        distinct = len(set(self.tokens))
        return ActionSequenceSummary(
            action_sequence_version=self.action_sequence_version,
            length=len(self.tokens),
            distinct_tokens=distinct,
            tokens_dropped=self.tokens_dropped,
            truncated=self.truncated,
            top_bigrams=_most_common(self.ngrams(2), keep),
            top_trigrams=_most_common(self.ngrams(3), keep),
            repetition_ratio=(1.0 - distinct / len(self.tokens)) if self.tokens else 0.0,
        )


def token_for(event: Event) -> str:
    """The token one event contributes.

    Sensor and action, because an action alone is ambiguous across sensors - a bare
    ``syscall`` says which sensor only by convention - and because a sensor that goes
    quiet is then visible as a vocabulary that lost its prefix.
    """
    return f"{event.sensor.value}{_TOKEN_SEPARATOR}{event.action}"


def build_action_sequence(
    events: Iterable[Event],
    *,
    max_length: int = MAX_SEQUENCE_LENGTH,
) -> ActionSequence:
    """Project an event stream into the ordered token sequence.

    A pure function of the events, so it drops into the replay seam beside the vector
    and the graph. The head is kept and the tail is dropped when the cap bites: a
    run's opening behaviour is what the later views line up against, and keeping an
    arbitrary window from the middle would make position stop meaning event index.
    """
    tokens: list[str] = []
    dropped = 0

    for event in events:
        if len(tokens) >= max_length:
            dropped += 1
            continue
        tokens.append(token_for(event))

    return ActionSequence(tokens=tuple(tokens), tokens_dropped=dropped)


def _most_common(counts: Counter[str], keep: int) -> dict[str, int]:
    """The ``keep`` most frequent entries, deterministically ordered.

    ``Counter.most_common`` breaks ties by insertion order, which makes the result
    depend on iteration order rather than on the data. Sorting by descending count
    and then by key makes two runs of the same events produce the same summary, which
    is what lets a test assert on one.
    """
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return dict(ordered[:keep])
