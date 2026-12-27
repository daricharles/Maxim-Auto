"""The reaper as a systemd-socket-activated service (ADR-017, ADR-019).

Wires the host-free ``app.reaper`` engine and ledger to two Unix sockets (one per peer role), the
forwarder transport, runtime-directory handling and K3 signing, and runs the background loop
(deadline and heartbeat sweeps, cleanup passes, the 30 s forwarder snapshot). Like the creation
broker it imports nothing from the backend's database, services, API or domain code.
"""
