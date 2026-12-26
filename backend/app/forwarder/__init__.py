"""Docker API forwarder core (ADR-017 §2; ``docs/adr/DRAFT-forwarder-spec.md``). Host-free (C-2).

Pure code: a strict request parser and allow-list, the signed-authorization pipeline, the in-memory
snapshot store and replay cache, and the inspect/list reduction. There is no socket, no daemon
connection and no service here: the transport hands the core request bytes and the peer UID, and the
core talks to the daemon only through the ``DaemonClient`` port. The forwarder service itself (C-4)
does not exist.
"""
