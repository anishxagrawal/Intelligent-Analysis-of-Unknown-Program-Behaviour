"""Stage 4/5 - behavioural telemetry.

The event schema defined here is, per the design, the single most important
interface in the system: every sensor produces it, and every later stage - feature
extraction, the behaviour graph, the report - consumes it. It is defined at the
behavioural level, so a future change of monitoring technology replaces the
producer without disturbing anything downstream.

v14 delivers the schema and a synthetic harness that produces it, so the stages
that consume events can be built and tested before a real sensor - which lives
inside the analysis VM - exists.
"""
