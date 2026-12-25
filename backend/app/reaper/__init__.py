"""Execution reaper protocol layer (ADR-017; design doc §4-§12).

Host-free: a hash-chained SQLite ledger, signed intent acks and attestations,
the ownership and cleanup rules, liveness, the stop latch and a cleanup engine
that talks to the daemon and runtime directories only through the ports in
``ports.py``. Nothing here opens a Docker socket, a Unix socket or a host path,
so it cannot delete anything real; tests drive it with fakes.

Like the creation broker, this is a separate trust domain. It shares only the
pure protocol primitives of ``app.creation_broker.canonical`` and ``.signing``
(under its own signing domain) and imports nothing from the backend's database,
services, API or domain code.
"""
