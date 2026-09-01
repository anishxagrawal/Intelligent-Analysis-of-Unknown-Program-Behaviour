"""Stage 3 - the detonation orchestrator.

Static triage (Stage 2) describes a sample without running it. Stage 3 runs it,
on a machine restored clean before each run and destroyed after, and records
which of the five ``RunOutcome`` states the run reached.

v11 builds the lifecycle against a fake provider, so the whole path - acquire a
clean machine, apply the profile, run, retain artifacts, destroy - is provable
without a hypervisor. The real hypervisor provider is a later, swap-in
implementation of the same protocol.
"""
