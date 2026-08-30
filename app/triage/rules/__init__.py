"""Rule packs: patterns worth reporting, kept as data rather than as code.

A rule pack is versioned, and the version lands on every report beside the
matches it produced. That is the whole point of keeping rules out of the code: a
match found today has to remain explicable a year from now, when the pack has
moved on.
"""

from __future__ import annotations
