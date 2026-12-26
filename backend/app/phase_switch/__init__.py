"""The root-owned phase-switch component (ADR-019 B.4, ADR-020 §18.1; backlog spec B).

Host-free core: a two-verb state machine over a ``NftDriver`` protocol. The real ``nft`` driver, the
systemd unit and the socket are host work and are not part of this package yet.
"""
