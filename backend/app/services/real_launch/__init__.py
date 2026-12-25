"""Backend side of real execution: request builder and readiness gate (ADR-020 §6.8, §7.2).

Both are pure of side effects: the builder turns declared adapter capabilities into
a transport-neutral provision request and never emits ``docker run`` argv; the gate
turns fresh broker and reaper hellos into a verdict and caches nothing. Neither
enables ``real``: the controls manifest still lists every control as unmet and the
launch evaluator still denies the class, so these only prepare the ground.
"""
