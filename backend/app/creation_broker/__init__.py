"""Creation-broker protocol (ADR-020 §6.5, §6.9, §7.2; ADR-017 §2A).

Host-free protocol layer only: canonical records, Ed25519 signing, the broker's
own policy and durable replay store, and record validation. Nothing here talks
to Docker, the reaper or the host, and nothing here makes ``real`` executable.
This package must not import the backend's database or service modules: the
broker is a separate trust domain and validates data, never in-process objects.
"""
