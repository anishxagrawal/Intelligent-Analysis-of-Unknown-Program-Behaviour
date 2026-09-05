"""Stage 6 - the analysis engine.

This is the one package in the project permitted verdict vocabulary. Every stage
before it is deliberately descriptive: static triage "describes and does not
judge", and the event schema "records what happened and never what it means".
Stage 6 is where that rule is lifted - on purpose, under control, and nowhere
else - because judging behaviour is precisely what an analysis engine is for.

The discipline that makes the crossing safe rather than silent lives here too: a
verdict is a conclusion with its evidence attached, or it does not exist. Every
finding carries the identifiers of the events that produced it, so "explain this
verdict" is answered by construction and Stage 7's rule that every claim cites an
event id is already true of the input it is handed.

v19 delivers the skeleton: the dynamic feature vector, the report type, and the
analysis seam wired through replay, exercised by a single trivial finding. The
detection layers, the behaviour graph and the calibrated signals come after, inside
a frame that already refuses an unsupported claim.
"""
