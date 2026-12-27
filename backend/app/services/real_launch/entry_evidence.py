"""Independent entry evidence for the fence (ADR-020 §7.8.4 steps 7-8).

The backend creates its own runtime-directory entries and therefore cannot vouch for them. This
source asks the reaper, which owns the directory, what is actually there (``lstat``, no link
followed) and turns each observation into ``EntryEvidence`` with ``verifier_id="reaper"``. It does
not compare against the declared policy: ``derive_real_final_spec`` does, and it requires equality.
Anything it cannot establish raises ``EvidenceUnavailable``, which stops the launch.

The choice of the reaper as the independent party is the "new reaper verification method" option of
§7.8.4, proposed here and still open as ADR-017 contract decision U-2: it flips no control.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from app.creation_broker.entries import (
    VERIFIER_ID,
    ObservationError,
    declared_entries,
    identity_digest,
    observed_policy,
    parse_observation_full,
)
from app.creation_broker.posix_acl import dir_acl_problem
from app.creation_broker.records import ProvisionRequest
from app.services.real_launch.clients import ClientUnavailable
from app.services.real_launch.final_spec import EntryEvidence
from app.services.real_launch.pipeline import EvidenceUnavailable


class ReaperEntryEvidence:
    def __init__(self, observe: Callable[[str], Mapping[str, Any]]) -> None:
        self._observe = observe

    def collect(self, request: ProvisionRequest) -> tuple[EntryEvidence, ...]:
        declared = declared_entries(request)
        if not declared:
            return ()
        try:
            identity_ok, observed, acls = parse_observation_full(
                self._observe(request.execution_id)
            )
        except (ClientUnavailable, ObservationError) as exc:
            raise EvidenceUnavailable("the reaper could not observe the entries") from exc
        if not identity_ok:
            raise EvidenceUnavailable("the runtime directory is not the one the reaper granted")
        if dir_acl_problem(*acls) is not None:
            raise EvidenceUnavailable("the runtime directory ACL is not the closed profile")
        out: list[EntryEvidence] = []
        for entry in observed:
            slot = declared.get(entry["name"])
            out.append(
                EntryEvidence(
                    name=entry["name"],
                    entry_kind=entry["kind"],
                    # an undeclared entry has no profile: derivation refuses it as undeclared
                    permission_profile_id=slot.permission_profile_id if slot else "",
                    observed_policy=observed_policy(entry),
                    verifier_id=VERIFIER_ID,
                    identity_digest=identity_digest(request.execution_id, entry),
                )
            )
        return tuple(out)
