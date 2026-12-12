"""File purpose: SEC-3.6 one-selection, internally verified scanner update orchestration.
Version/date: SENT-INF / 2026-12-04
Company: Blacksmith Labs
Owner: Habip.D

Only explicitly selected official releases can be activated. The caller gives
one human confirmation; all SHA-256 comparisons remain internal and mandatory.
"""
from __future__ import annotations

from sentinel.config import Paths
from sentinel.services.release_updates import ReleaseError, ReleaseResult, ReleaseUpdateService
from sentinel.services.semgrep_updates import SemgrepUpdateService
from sentinel.services.versions import _version_tuple


def update_selected(paths: Paths, scanner: str, *, expected_version: str,
                    owner_confirmed: bool, allow_network: bool,
                    native_service: ReleaseUpdateService | None = None,
                    semgrep_service: SemgrepUpdateService | None = None, progress=None) -> ReleaseResult:
    if not owner_confirmed or not allow_network:
        raise ReleaseError('Explicit selection, confirmation and network authorization required')
    if _version_tuple(expected_version) is None:
        raise ReleaseError('No stable official release selected')
    if scanner == 'semgrep':
        service = semgrep_service or SemgrepUpdateService(paths, progress=progress)
        prepared = service.prepare(allow_network=True, expected_version=expected_version)
        if prepared.state == 'up-to-date':
            return prepared
        if prepared.state != 'prepared' or prepared.version != expected_version:
            raise ReleaseError('Official Semgrep version changed; refresh available updates')
        verified = service.verify()
        if verified.version != expected_version or verified.digest != prepared.digest:
            raise ReleaseError('Prepared Semgrep version or candidate hash changed')
        return service.activate(yes=True, expected_digest=verified.digest)
    if scanner not in ('gitleaks', 'osv', 'zizmor'):
        raise ReleaseError('Unknown scanner selection')
    service = native_service or ReleaseUpdateService(paths, progress=progress)
    try:
        prepared = service.prepare(scanner, allow_network=True, replace=False)
    except ReleaseError as exc:
        if 'Candidate exists' not in str(exc):
            raise
        prepared = service.prepare(scanner, allow_network=True, replace=True)
    if prepared.state == 'up-to-date':
        return prepared
    if prepared.state != 'prepared':
        raise ReleaseError('Official release candidate is not verified')
    if prepared.version != expected_version:
        # Existing verified cache may target an older release than the table.
        prepared = service.prepare(scanner, allow_network=True, replace=True)
        if prepared.version != expected_version:
            raise ReleaseError('Publisher changed the selected release; refresh available updates')
    verified = service.verify(scanner)
    if verified.version != expected_version or verified.digest != prepared.digest:
        raise ReleaseError('Publisher release verification mismatch')
    # Internal use of computed digest, never an operator-entered fingerprint.
    return service.activate(scanner, sha256=verified.digest, yes=True)


def approve_initial_semgrep(paths: Paths, *, owner_confirmed: bool, allow_network: bool,
                            expected_version: str | None = None, semgrep_service: SemgrepUpdateService | None = None, progress=None) -> ReleaseResult:
    """Approve only an initially unapproved, already publisher-wheel-pinned host.

    Explicit selection authorizes verifying the exact pinned release and its
    dependency closure; the caller never types or substitutes a digest.
    """
    if not owner_confirmed or not allow_network:
        raise ReleaseError('Explicit selection and network authorization required')
    service = semgrep_service or SemgrepUpdateService(paths, progress=progress)
    prepared = service.prepare(allow_network=True, initial=True, expected_version=expected_version)
    if prepared.state != 'prepared':
        raise ReleaseError('Initial pinned Semgrep candidate not prepared')
    verified = service.verify()
    if verified.version != prepared.version or verified.digest != prepared.digest:
        raise ReleaseError('Initial Semgrep candidate changed')
    return service.activate(yes=True, expected_digest=verified.digest)
