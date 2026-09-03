"""Stage 4 - the analysis environment's components.

The pieces that make a run observable and controllable: the simulated internet
(v15), and later the sensors and the evasion knobs (v16). Each is built and tested
here against a local harness before it runs inside a real VM, so the logic is
proven where a hypervisor is not needed.
"""
