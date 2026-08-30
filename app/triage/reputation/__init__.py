"""What is already known about a sample, from sources that are not the sample.

Two rules govern this package, and both are about disclosure and auditability
rather than about accuracy.

**Nothing reaches the network unless somebody turned it on.** Submitting a hash
to a third party tells that party this system holds the sample. For a targeted
sample, that tells the attacker they were caught. Sources are offline by
default, enabled one at a time, and every lookup is logged.

**Every record says where it came from.** A reputation record without
provenance is an assertion, and an assertion that makes a pipeline stop looking
is exactly what an attacker would want to plant.
"""

from __future__ import annotations
