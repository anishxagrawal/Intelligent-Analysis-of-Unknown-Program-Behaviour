"""A small, safe, versioned rule engine and the pack it evaluates.

The industry format for this is YARA, and it is deliberately not used here. The
reasoning is the one v7 already applied to parsers: this code matches patterns
against attacker-controlled bytes, and libyara is native code, so a bug in it is
a memory-safety fault the isolation harness can only contain rather than an
exception it records. The project paid a coverage cost to avoid exactly that when
it chose pefile and pyelftools over LIEF, and a scanner is the worst place to
take the risk back.

So the engine here is pure Python and deliberately small. It matches *literal
byte patterns*, not regular expressions, which removes catastrophic-backtracking
denial of service by construction rather than by a timeout racing it. The rules
are typed Python data validated by mypy, and the pack carries a version that is
recorded on every report, so a match months old stays explainable.

What it is not: a replacement for a community rule feed. It carries a handful of
descriptive rules over content this project already extracts. If broad
YARA-ecosystem matching is ever wanted, it belongs behind a boundary as an
optional source, never as a dependency of the core.
"""

from __future__ import annotations
