"""Stage 2 - static triage.

Triage parses a sample without executing it, and records what it found. The
boundary it must hold is written out in ``docs/plans/stage-2-static-triage.md``
and repeated here because it is the thing most likely to erode:

**This package describes, it does not judge.** It may report that a section has
an entropy of 7.94 and that no imports were recognised. It may not report that a
sample is malicious, clean or safe. Classification needs dynamic evidence that
static triage does not have, and it belongs to Stage 6.

Everything derived from a sample - strings, resource names, archive member
names, certificate subjects - is attacker-controlled text. It is stored as
opaque data, never interpolated into a command line, never used as a filesystem
path, and never rendered inline.
"""

from __future__ import annotations
