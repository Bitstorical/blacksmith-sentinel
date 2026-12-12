"""File purpose: Reviewed scanner execution contracts and bounded argument planning.
Version/date: SENT-STD.3.5A / 2026-12-12
Company: Blacksmith Labs
Owner: Habip.D

No dynamic plugins, shell interpolation, downloads or trust decisions here.
The existing runner remains the only scanner activation and evidence writer.
"""
from __future__ import annotations

import os
import json
import struct
from dataclasses import dataclass
from types import MappingProxyType


class ExecutionPlanError(ValueError):
    pass


@dataclass(frozen=True)
class ExecutionContract:
    output: str  # reviewed output option, or stdout
    valid_exit: frozenset[int]
    target_layout: str  # paths, lockfiles, or single
    batch_safe: bool = False


CONTRACTS = MappingProxyType({
    'semgrep': ExecutionContract('--output', frozenset({0}), 'paths', True),
    'gitleaks': ExecutionContract('--report-path', frozenset({0, 1}), 'single'),
    'osv': ExecutionContract('--output-file', frozenset({0, 1}), 'lockfiles', True),
    # Keep the entire workflow set together: don't silently reduce cross-file context.
    'zizmor': ExecutionContract('stdout', frozenset({0, 11, 12, 13, 14}), 'paths'),
})
# Conservative maximum including pointer overhead; reserve room for OS bookkeeping.
MAX_ARG_BYTES = 64 * 1024
RESERVE_BYTES = 16 * 1024


def _cost(value: str) -> int:
    return len(os.fsencode(value)) + 1 + struct.calcsize('P')


def argument_budget(environment: dict[str, str]) -> int:
    try:
        limit = os.sysconf('SC_ARG_MAX')
    except (OSError, ValueError, AttributeError):
        limit = 128 * 1024
    if limit <= 0:
        limit = 128 * 1024
    return min(MAX_ARG_BYTES, limit - RESERVE_BYTES - sum(_cost(k + '=' + v) for k, v in environment.items()))


def output_command(name: str, command: list[str], output: str, raw: str) -> list[str]:
    """Redirect only the known output option, never a matching source argument."""
    option = CONTRACTS[name].output
    args = list(command)
    if option == 'stdout':
        return args
    try:
        idx = args.index(option) + 1
        if args[idx] != output:
            raise ExecutionPlanError('Unexpected scanner output destination')
        args[idx] = raw
    except (ValueError, IndexError) as exc:
        raise ExecutionPlanError('Scanner output option missing or invalid') from exc
    return args


@dataclass(frozen=True)
class ExecutionPlan:
    commands: tuple[tuple[str, ...], ...]
    candidate_count: int | None


def plan(name: str, command: list[str], environment: dict[str, str], *, standalone: bool) -> ExecutionPlan:
    """Partition explicit independent inputs, never truncate them.

    Legacy and directory/history commands remain single invocations. For Zizmor
    preserve the complete workflow set and fail explicitly if it cannot fit.
    """
    contract = CONTRACTS[name]
    budget = argument_budget(environment)
    prefix, targets, suffix = list(command), [], []
    count = None
    if standalone and contract.target_layout == 'paths':
        marker = '--no-git-ignore' if name == 'semgrep' else '--format=json-v1'
        try:
            split = command.index(marker) + 1
        except ValueError as exc:
            raise ExecutionPlanError('Missing reviewed target boundary') from exc
        prefix, targets = command[:split], command[split:]
        count = len(targets)
        if not targets or any(not os.path.isabs(p) for p in targets):
            raise ExecutionPlanError('Expected explicit absolute source targets')
    elif standalone and contract.target_layout == 'lockfiles':
        # OSV's reviewed CLI has a contiguous lockfile argument block.
        indexes = [i for i, arg in enumerate(command) if arg.startswith('--lockfile=')]
        if not indexes or indexes != list(range(indexes[0], indexes[-1] + 1)):
            raise ExecutionPlanError('Missing or noncontiguous lockfile targets')
        prefix, targets, suffix = command[:indexes[0]], command[indexes[0]:indexes[-1]+1], command[indexes[-1]+1:]
        count = len(targets)
    total = sum(map(_cost, command))
    if total <= budget:
        return ExecutionPlan((tuple(command),), count)
    if not standalone or not contract.batch_safe or not targets:
        raise ExecutionPlanError('Scanner argument budget exceeded; select a narrower target (no files silently omitted)')
    overhead = sum(map(_cost, prefix + suffix))
    batches, chunk, used = [], [], overhead
    for target in targets:
        cost = _cost(target)
        if overhead + cost > budget:
            raise ExecutionPlanError('A scanner target cannot fit within the argument budget')
        if chunk and used + cost > budget:
            batches.append(tuple(prefix + chunk + suffix))
            chunk, used = [], overhead
        chunk.append(target)
        used += cost
    if chunk:
        batches.append(tuple(prefix + chunk + suffix))
    return ExecutionPlan(tuple(batches), count)


def finding_count(name: str, safe: dict | list) -> int:
    if name == 'osv':
        return sum(len(p.get('vulnerabilities', [])) for g in safe['results'] for p in g.get('packages', []))
    return len(safe['results']) if isinstance(safe, dict) else len(safe)


def merge(name: str, combined: dict | list | None, safe: dict | list) -> dict | list:
    """Merge already validated/redacted evidence; preserve per-input results."""
    if combined is None:
        return safe
    if name in {'semgrep', 'osv'}:
        combined['results'].extend(safe['results'])
        if name == 'semgrep':
            combined['analysis_warnings'].extend(safe['analysis_warnings'])
    else:
        combined.extend(safe)
    return combined


def unique_results(name: str, safe: dict | list) -> dict | list:
    """Remove only exact normalized duplicates. Distinct source locations stay.

    OSV advisories in different manifests are distinct provenance; no cross-file
    collapsing. The report can additionally group equivalent package advisories.
    """
    def distinct(rows):
        seen = set()
        result = []
        for row in rows:
            key = json.dumps(row, sort_keys=True, ensure_ascii=True, separators=(',', ':'))
            if key not in seen:
                seen.add(key)
                result.append(row)
        return result
    if name not in {'semgrep', 'osv'}:
        return safe
    if name == 'osv':
        for group in safe['results']:
            for package in group['packages']:
                package['vulnerabilities'] = distinct(package['vulnerabilities'])
            group['packages'] = distinct(group['packages'])
    safe['results'] = distinct(safe['results'])
    if name == 'semgrep':
        safe['analysis_warnings'] = distinct(safe['analysis_warnings'])
    return safe
