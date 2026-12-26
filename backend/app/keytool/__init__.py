"""``cybersentinel-keys``: the root-run signing-key tool (ADR-019 B.3; backlog spec A).

The library holds all logic and touches the host only through ``Host`` and a ``Layout``, so it is
tested against temporary directories. The CLI wrapper in ``scripts/cybersentinel-keys`` is the only
thing that binds it to real paths.
"""
