"""File purpose: Conservative native scanner coverage evidence reconciliation.
Version/date: SENT-STD.3.9A.1 / 2026-12-12
Company: Black < Smith Labs
Owner: Habip.D

Native targeting/package inventory is not a per-rule or per-package analysis
attestation. Finding locations are a lower bound, never proof of clean inputs.
Only reviewed candidate paths are retained; native diagnostic text is discarded.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
import hashlib
import json
import os
import re
import tempfile

from sentinel.scanners import EXECUTION_CONTRACTS, SCANNERS, require_bindings

SCHEMA = 'sentinel-source-coverage-v1'
MAX_DETAIL_BYTES = 1024 * 1024
MAX_DETAILS = 10000
MAX_INVENTORY_BYTES = 32 * 1024 * 1024
MAX_MANIFEST_BYTES = 10_000_000
MAX_DECLARATION_BYTES_TOTAL = 32 * 1024 * 1024
MAX_MISMATCH_DETAILS = 128
MAX_REQUIREMENT_LINE = 16384
MISMATCH_REASONS = frozenset({"native_name_missing", "native_version_unresolved", "native_version_differs"})
LOCK_MATCH_STATES = frozenset({"compatible_candidate", "incompatible_candidate", "ambiguous_candidate", "native_identity_missing", "not_comparable"})
DEPENDENCY_REASONS = frozenset({"missing_name", "missing_ecosystem", "missing_version", "invalid_identity"})
DECLARATION_KINDS = frozenset({"exact_pin", "version_constraint", "conditional", "include", "option_or_direct_reference", "unsupported", "npm_resolved_entry", "npm_unresolved_entry", "include_selected_target", "include_unverified_target", "unpinned", "hash_qualified_pin"})
STATES = frozenset({'native_target_reported', 'native_package_source_reported',
                    'finding_evidence_only', 'partial', 'native_skipped', 'unknown'})
SKIP_REASONS = frozenset({'cli_include_flags_do_not_match', 'cli_exclude_flags_match',
    'exceeded_size_limit', 'analysis_failed_parser_or_internal_error', 'excluded_by_config',
    'wrong_language', 'too_big', 'minified', 'binary', 'irrelevant_rule', 'too_many_matches',
    'Gitignore_patterns_match', 'Dotfile', 'Nonexistent_file', 'insufficient_permissions',
    'Semgrepignore_patterns_match', 'semgrepignore_patterns_match', 'gitignore_patterns_match'})


class CoverageError(ValueError):
    pass


def _path(value, root):
    if not isinstance(value, str) or not value or len(value) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise CoverageError('Invalid native coverage path')
    path = Path(value)
    if '..' in path.parts:
        raise CoverageError('Invalid native coverage path')
    path = path if path.is_absolute() else root / path
    if not path.is_relative_to(root) or path == root:
        raise CoverageError('Native coverage path outside project')
    return path


def _batch_targets(name, batch, selected):
    contract = EXECUTION_CONTRACTS[name]
    if contract.target_layout == 'paths':
        return {Path(p) for p in batch[batch.index(contract.target_marker) + 1:]}
    if contract.target_layout == 'lockfiles':
        from standalone_scope import osv_lockfile_argument
        args = {a for a in batch if a.startswith('--lockfile=')}
        result = {p for p in selected if osv_lockfile_argument(p) in args}
        if len(result) != len(args):
            raise CoverageError('Lockfile batch does not match selected inventory')
        return result
    return set(selected)  # directory scope, not explicit file submission


def _semgrep(collector, native, allowed):
    paths = native.get('paths')
    if paths is None:
        collector.diagnostics['native_target_inventory_missing'] += 1
    else:
        if not isinstance(paths, dict) or not isinstance(paths.get('scanned'), list):
            raise CoverageError('Malformed Semgrep targeting evidence')
        collector.channels['native_target_inventory_batches'] += 1
        for value in paths['scanned']:
            collector.record(value, allowed, 'target')
        skipped = paths.get('skipped')
        if skipped is None:
            collector.diagnostics['native_skip_inventory_missing'] += 1
        else:
            if not isinstance(skipped, list):
                raise CoverageError('Malformed Semgrep skip inventory')
            collector.channels['native_skip_inventory_batches'] += 1
            for row in skipped:
                if not isinstance(row, dict) or not isinstance(row.get('reason'), str):
                    raise CoverageError('Malformed Semgrep skip record')
                # Skip reports may describe files outside this explicit batch.
                # Do not retain their paths or apply them to another batch.
                try:
                    p = _path(row.get('path'), collector.root)
                except CoverageError:
                    collector.diagnostics['unattributed_native_skip_records'] += 1
                    continue
                if p not in allowed:
                    collector.diagnostics['unattributed_native_skip_records'] += 1
                    continue
                reason = row['reason'] if row['reason'] in SKIP_REASONS else 'other_native_skip'
                collector.records[p]['skip_reasons'].add(reason)
                collector.records[p]['skip'] = True
    for row in native['results']:
        collector.record(row.get('path'), allowed, 'finding')
    # Called only after the existing strict error normalization succeeded.
    for row in native.get('errors', []):
        collector.record(row.get('path'), allowed, 'warning')
    skipped_rules = native.get('skipped_rules')
    if skipped_rules:
        collector.diagnostics['native_skipped_rules_present'] += 1


def _gitleaks(collector, native, allowed):
    for row in native:
        collector.record(row.get('File'), allowed, 'finding')


def _identity(ecosystem, name, version):
    # PEP 503 canonical name; do not guess versions or collapse npm case.
    if ecosystem == 'PyPI':
        name = re.sub(r'[-_.]+', '-', name).lower()
    return hashlib.sha256(json.dumps((ecosystem, name, version)).encode()).hexdigest()


def _release_tuple(value):
    # Only plain numeric release segments. No inferred prerelease, epoch,
    # local version, wildcard or marker semantics. PEP 440 zero padding.
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,12}){0,15}", value):
        return None
    parts = tuple(int(v) for v in value.split('.'))
    while len(parts) > 1 and parts[-1] == 0:
        parts = parts[:-1]
    return parts


def _name(ecosystem, name):
    return re.sub(r'[-_.]+', '-', name).lower() if ecosystem == 'PyPI' else name


def _logical_requirements(text):
    """Join pip-style continuation lines, never expand variables or follow references."""
    pending = ''
    for physical in text.splitlines():
        if not physical.strip() or physical.lstrip().startswith('#'):
            continue
        line = physical.rstrip()
        continuation = line.endswith('\\') and not line.endswith('\\\\')
        # Preserve the actual separation between tokens. Never turn an
        # invalid concatenation into a valid pin by inserting whitespace.
        pending += line[:-1] if continuation else line
        if len(pending) > MAX_REQUIREMENT_LINE:
            raise ValueError('Logical requirement exceeds limit')
        if not continuation:
            logical = re.split(r'\s+#', pending.strip(), maxsplit=1)[0].strip()
            if logical:
                yield logical
            pending = ''
    if pending:
        yield pending + '\\'


_PIN = re.compile(r'([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[A-Za-z0-9_,.-]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)')
_HASH_SUFFIX = re.compile(r'(?:\s+--hash(?:=|\s+)sha256:[0-9a-fA-F]{64})+\s*$')
_DECL = re.compile(r'([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[A-Za-z0-9_,.-]+\])?\s*(.*)')
_SIMPLE_SPEC = re.compile(r'(==|!=|>=|<=|>|<|~=)\s*([0-9]{1,12}(?:\.[0-9]{1,12}){0,15})')


def _simple_specs(spec):
    if not spec:
        return ()
    result = []
    for clause in spec.split(','):
        match = _SIMPLE_SPEC.fullmatch(clause.strip())
        if not match or (match[1] == '~=' and '.' not in match[2]):
            return None
        result.append((match[1], match[2]))
    return tuple(result)


def _satisfies_numeric(version, specs):
    value = _release_tuple(version)
    if value is None or specs is None:
        return None
    for op, bound in specs:
        target = _release_tuple(bound)
        if op == '~=':
            prefix = tuple(int(v) for v in bound.split('.')[:-1])
            padded = value + (0,) * max(0, len(prefix) - len(value))
            if value < target or padded[:len(prefix)] != prefix:
                return False
        elif not {'==': value == target, '!=': value != target, '>=': value >= target,
                  '<=': value <= target, '>': value > target, '<': value < target}[op]:
            return False
    return True


def _expected_dependencies(path, selected, budget):
    """Read only authorized manifests; comparable literal identities, not a solver."""
    from standalone_scope import _open_regular_nofollow, is_requirements_variant
    kinds, expected, pins, constraints = Counter(), set(), {}, []
    metadata = {'pins': pins, 'constraints': constraints, 'sha256': None}
    def finish(status):
        return status, kinds, expected, metadata
    if not (is_requirements_variant(path) or path.name in {'requirements.lock', 'package-lock.json', 'npm-shrinkwrap.json'}):
        return finish('unsupported_format')
    try:
        limit = min(MAX_MANIFEST_BYTES, budget[0])
        if not limit:
            return finish('manifest_limit')
        with _open_regular_nofollow(path) as stream:
            raw = stream.read(limit + 1)
        budget[0] = max(0, budget[0] - len(raw))
        if len(raw) > limit:
            return finish('manifest_limit')
        metadata['sha256'] = hashlib.sha256(raw).hexdigest()
        if path.name in {'package-lock.json', 'npm-shrinkwrap.json'}:
            obj = json.loads(raw)
            packages = obj.get('packages') if isinstance(obj, dict) else None
            if not isinstance(packages, dict) or obj.get('lockfileVersion') not in (2, 3):
                return finish('unsupported_format')
            for location, entry in packages.items():
                if location == '':
                    continue
                name = location.rsplit('node_modules/', 1)[-1] if isinstance(location, str) and 'node_modules/' in location else ''
                version = entry.get('version') if isinstance(entry, dict) else None
                if (not name or not re.fullmatch(r'(?:@[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]+', name)
                        or not isinstance(entry, dict) or entry.get('link') or entry.get('optional')
                        or entry.get('name', name) != name or not isinstance(version, str)
                        or not re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?', version)):
                    kinds['npm_unresolved_entry'] += 1
                    continue
                kinds['npm_resolved_entry'] += 1
                identity = _identity('npm', name, version)
                expected.add(identity); pins[identity] = ('npm', name, version)
        else:
            for line in _logical_requirements(raw.decode('utf-8-sig')):
                if re.match(r'^(?:-r|-c|--requirement|--constraint)(?:[=\s]|$)', line) or re.match(r'^-[rc]\S', line):
                    kinds['include'] += 1
                    ref = re.fullmatch(r'(?:-[rc]\s*|--(?:requirement|constraint)[=\s]+)([^\s]+)', line)
                    value = Path(ref[1]) if ref else None
                    if value is not None and not value.is_absolute() and '..' not in value.parts and path.parent / value in selected:
                        kinds['include_selected_target'] += 1
                    else:
                        kinds['include_unverified_target'] += 1
                elif line.startswith('-') or '@' in line or '://' in line or '\\' in line:
                    kinds['option_or_direct_reference'] += 1
                elif ';' in line:
                    kinds['conditional'] += 1
                else:
                    hashed = _HASH_SUFFIX.search(line)
                    body = line[:hashed.start()].strip() if hashed else line
                    pin = _PIN.fullmatch(body)
                    if pin:
                        kinds['exact_pin'] += 1
                        if hashed:
                            kinds['hash_qualified_pin'] += 1
                        identity = _identity('PyPI', *pin.groups())
                        expected.add(identity); pins[identity] = ('PyPI', *pin.groups())
                    else:
                        decl = _DECL.fullmatch(line)
                        if decl and not decl[2]:
                            kinds['unpinned'] += 1
                            constraints.append((_name('PyPI', decl[1]), ()))
                        elif decl and decl[2][0:1] in ('<','>','=','!','~') and '--' not in decl[2]:
                            kinds['version_constraint'] += 1
                            constraints.append((_name('PyPI', decl[1]), _simple_specs(decl[2])))
                        else:
                            kinds['unsupported'] += 1
        return finish('inspected' if kinds else 'no_direct_declarations')
    except (OSError, ValueError, UnicodeError):
        # Never use a partially parsed expected set as complete evidence.
        expected.clear(); pins.clear(); constraints.clear()
        return finish('unavailable')


def _compare_literals(expected, metadata, row):
    native = row.get('canonical_packages', set())
    native_names = row.get('native_names', {})
    unresolved_names = row.get('unresolved_names', set())
    modes, reasons, details = Counter(), Counter(), []
    for identity in sorted(expected):
        if identity in native:
            modes['exact'] += 1
            continue
        ecosystem, name, version = metadata['pins'][identity]
        key = (ecosystem, _name(ecosystem, name))
        versions = native_names.get(key, set())
        release = _release_tuple(version) if ecosystem == 'PyPI' else None
        if release is not None and any(_release_tuple(v) == release for v in versions):
            modes['numeric_release_equivalent'] += 1
            continue
        reason = ('native_version_differs' if versions else 'native_version_unresolved' if key in unresolved_names else 'native_name_missing')
        reasons[reason] += 1
        if len(details) < MAX_MISMATCH_DETAILS:
            details.append({'identity_sha256': identity, 'reason': reason})
    return modes, reasons, details


def _candidate_lock_compatibility(path, metadata, expected_dependencies, records):
    """Compare against a selected conventional sibling, not proof of lock provenance.

    Never infer installed versions or replace unresolved native identity evidence.
    """
    counts = Counter()
    lock = path.parent / 'requirements.lock'
    if path == lock or lock not in expected_dependencies or not metadata['constraints']:
        return counts
    status, kinds, expected, lock_meta = expected_dependencies[lock]
    if status != 'inspected' or set(kinds) - {'exact_pin', 'hash_qualified_pin'} or not expected:
        counts['not_comparable'] = len(metadata['constraints']); return counts
    versions = defaultdict(set)
    row = records.get(lock, {})
    native = row.get('canonical_packages', set())
    for identity, (eco, name, version) in lock_meta['pins'].items():
        if eco == 'PyPI':
            versions[_name(eco, name)].add((version, identity in native))
    for name, specs in metadata['constraints']:
        candidates = versions.get(name, set())
        if specs is None:
            counts['not_comparable'] += 1
        elif len(candidates) > 1:
            counts['ambiguous_candidate'] += 1
        elif not candidates:
            counts['native_identity_missing'] += 1
        else:
            version, reported = next(iter(candidates))
            compatible = _satisfies_numeric(version, specs)
            counts['native_identity_missing' if not reported else 'not_comparable' if compatible is None else
                   'compatible_candidate' if compatible else 'incompatible_candidate'] += 1
    return counts

def _osv(collector, native, allowed):
    for group in native['results']:
        p = collector.record((group.get('source') or {}).get('path'), allowed, 'package_source')
        row = collector.records[p]
        for package in group.get('packages', []):
            info = package.get('package') or {}
            identity = tuple(info.get(k) for k in ('ecosystem', 'name', 'version'))
            if all(isinstance(x, str) and x.strip() and len(x) <= 4096 for x in identity):
                row['packages'].add(hashlib.sha256(json.dumps(identity).encode()).hexdigest())
                row.setdefault('canonical_packages', set()).add(_identity(*identity))
                row.setdefault('native_names', defaultdict(set))[(identity[0], _name(identity[0], identity[1]))].add(identity[2])
            else:
                row['unresolved_packages'] += 1
                if all(isinstance(v, str) and v.strip() and len(v) <= 4096 for v in identity[:2]):
                    row.setdefault('unresolved_names', set()).add((identity[0], _name(identity[0], identity[1])))
                # One deterministic primary reason per record; never store metadata.
                reason = next((f'missing_{k}' for k, v in zip(('ecosystem','name','version'), identity)
                               if v is None or (isinstance(v, str) and not v.strip())), 'invalid_identity')
                row.setdefault('unresolved_reasons', Counter())[reason] += 1
            if package.get('vulnerabilities'):
                row['finding'] = True
    collector.channels['native_package_result_batches'] += 1


def _zizmor(collector, native, allowed):
    for row in native.get('findings', []) if isinstance(native, dict) else native:
        # Only local workflow locations carry project-level evidence. The
        # native format can also describe remote or symbolic locations.
        matched = False
        for loc in row.get('locations', []):
            if not isinstance(loc, dict):
                continue
            key = (loc.get('symbolic') or {}).get('key') or {}
            local = key.get('Local') if isinstance(key, dict) else None
            if not isinstance(local, dict):
                continue
            collector.record(local.get('verbatim_path'), allowed, 'finding')
            matched = True
        if not matched:
            collector.diagnostics['unattributed_finding_records'] += 1



def _zizmor_completion(collector, allowed, stderr):
    # v1.32.0 main.rs emits this INFO event after the configured audit loop.
    # An exact line match is deliberately conservative; future layouts remain unknown.
    pattern = re.compile(r'^INFO +(?:audit: *)?zizmor: 🌈 completed (.+)$')
    offline_notice = ('zizmor is running in offline mode by default; some audits and auto-fixes will not be available. '
                      'see https://docs.zizmor.sh/usage/#operating-modes for details')
    if any(any(ord(c) < 32 or ord(c) == 127 for c in str(p)) or str(p).splitlines() != [str(p)] for p in allowed):
        collector.diagnostics['workflow_completion_missing'] += len(allowed)
        return
    matched = set()
    startup = False
    offline_notice_seen = False
    # A warning or arbitrary multiline diagnostic could contain source-controlled
    # text. Only accept the narrow known clean log grammar; otherwise retain
    # the original finding-only/unknown classification.
    for line in stderr.splitlines():
        match = pattern.fullmatch(line.lstrip())
        if not match:
            if not line.strip():
                continue
            if not startup and not matched and re.fullmatch(r'INFO +zizmor: 🌈 zizmor v1\.32\.0', line.lstrip()):
                startup = True
                continue
            if (startup and not matched and not offline_notice_seen and
                    re.fullmatch(r'WARN +(?:audit: *)?zizmor: ' + re.escape(offline_notice), line.lstrip())):
                offline_notice_seen = True
                continue
            collector.diagnostics['workflow_completion_unverified_log'] += 1
            collector.diagnostics['workflow_completion_missing'] += len(allowed)
            return
        try:
            p = _path(match[1], collector.root)
            if not Path(match[1]).is_absolute() or p not in allowed:
                raise CoverageError('Unattributed workflow completion')
        except CoverageError:
            collector.diagnostics['unattributed_workflow_completion'] += 1
            collector.diagnostics['workflow_completion_missing'] += len(allowed)
            return
        if not startup or p in matched:
            collector.diagnostics['workflow_completion_unverified_log'] += 1
            collector.diagnostics['workflow_completion_missing'] += len(allowed)
            return
        matched.add(p)
    for p in matched:
        collector.record(str(p), allowed, 'target')
    if matched:
        collector.channels['native_workflow_completion_batches'] += 1
    if matched != allowed:
        collector.diagnostics['workflow_completion_missing'] += len(allowed - matched)


class _Inventory:
    """Bounded, private, content-addressed evidence; existing ledger remains authority."""
    def __init__(self, directory):
        self.directory = directory
        self.digest = hashlib.sha256(); self.size = self.count = 0; self.truncated = False
        self.file = None; self.temp = None

    def __enter__(self):
        if self.directory is not None:
            if self.directory.is_symlink() or not self.directory.is_dir():
                raise CoverageError('Unsafe coverage inventory directory')
            fd, self.temp = tempfile.mkstemp(prefix='.coverage-', dir=self.directory)
            self.file = os.fdopen(fd, 'wb')
        return self

    def add(self, row):
        if self.file is None or self.truncated:
            return
        data = (json.dumps(row, ensure_ascii=True, separators=(',', ':'), sort_keys=True) + '\n').encode('ascii')
        if self.size + len(data) > MAX_INVENTORY_BYTES:
            self.truncated = True
            return
        self.file.write(data); self.digest.update(data); self.size += len(data); self.count += 1

    def publish(self):
        if self.file is None:
            return None
        self.file.flush(); os.fsync(self.file.fileno()); self.file.close()
        digest = self.digest.hexdigest()
        name = f'coverage-{digest}.jsonl'
        dest = self.directory / name
        if dest.is_symlink():
            raise CoverageError('Unsafe coverage inventory destination')
        os.replace(self.temp, dest); self.temp = None
        return {'file': name, 'sha256': digest, 'bytes': self.size, 'records': self.count, 'truncated': self.truncated}

    def __exit__(self, *args):
        if self.file is not None and not self.file.closed:
            self.file.close()
        if self.temp is not None:
            Path(self.temp).unlink(missing_ok=True)


_HANDLERS = require_bindings({'semgrep': _semgrep, 'gitleaks': _gitleaks,
                             'osv': _osv, 'zizmor': _zizmor}, SCANNERS, stage='coverage evidence')


class CoverageCollector:
    def __init__(self, name, scope):
        self.name, self.root = name, scope.root
        inventory = scope.discover()
        inventory.require_safe()
        self.selected = set(scope._targets(name, inventory.files))
        self.discovered = len(inventory.files)
        self.excluded_entries = len(inventory.exclusions)
        self.records = defaultdict(lambda: {'skip_reasons': set(), 'packages': set(), 'unresolved_packages': 0})
        self.submitted = set()
        self.diagnostics, self.channels = Counter(), Counter()
        self.batches = 0
        # Inspect declarations before the final fingerprint, not after it.
        budget = [MAX_DECLARATION_BYTES_TOTAL]
        self.expected_dependencies = ({p: _expected_dependencies(p, self.selected, budget) for p in sorted(self.selected)}
                                      if name == "osv" else {})

    def record(self, value, allowed, kind):
        p = _path(value, self.root)
        if p not in allowed or p not in self.selected:
            raise CoverageError('Native coverage evidence outside authorized batch')
        self.records[p][kind] = True
        return p

    def accept(self, batch, native, *, stderr=None, version=None):
        allowed = _batch_targets(self.name, batch, self.selected)
        if not allowed or not allowed <= self.selected or allowed & self.submitted:
            raise CoverageError('Execution batch does not match selected coverage inventory')
        _HANDLERS[self.name](self, native, allowed)
        if self.name == "zizmor" and version == "1.32.0" and stderr is not None:
            _zizmor_completion(self, allowed, stderr)
        self.submitted.update(allowed)
        self.batches += 1

    def finish(self, inventory_directory=None):
        with _Inventory(inventory_directory) as inventory:
            return self._finish(inventory)

    def _finish(self, inventory):
        from security_report import redact
        if self.submitted != self.selected:
            raise CoverageError('Coverage inventory does not reconcile with all submitted batches')
        counts, details = Counter(), []
        nbytes, package_total, unresolved_total, native_targets, finding_paths = 0, 0, 0, 0, 0
        skip_counts = Counter()
        unresolved_reasons, declaration_kinds, manifest_states = Counter(), Counter(), Counter()
        expected_total = matched_total = 0
        match_modes, mismatch_reasons, lock_states = Counter(), Counter(), Counter()
        for p in sorted(self.selected):
            row = self.records.get(p) or {'skip_reasons': (), 'packages': (), 'unresolved_packages': 0}
            target, package_source, finding = (bool(row.get(k)) for k in ('target', 'package_source', 'finding'))
            native_targets += target
            finding_paths += finding
            if row.get('warning') or (row.get('skip') and (target or finding)):
                state = 'partial'
            elif row.get('skip'):
                state = 'native_skipped'
            elif target:
                state = 'native_target_reported'
            elif package_source:
                state = 'native_package_source_reported'
            elif finding:
                state = 'finding_evidence_only'
            else:
                state = 'unknown'
            counts[state] += 1
            package_total += len(row['packages'])
            unresolved_total += row['unresolved_packages']
            relative = p.relative_to(self.root).as_posix()
            # An opaque ID preserves identity even if a path needs redaction.
            detail = {'path': redact(relative), 'path_id': hashlib.sha256(relative.encode('utf-8', 'surrogatepass')).hexdigest(),
                      'state': state, 'native_target_reported': target, 'finding_evidence': finding}
            if row['skip_reasons']:
                detail['skip_reasons'] = sorted(row['skip_reasons'])
                skip_counts.update(row['skip_reasons'])
            if row.get('warning'):
                detail['analysis_warning'] = True
            if self.name == 'osv':
                reasons = row.get('unresolved_reasons', Counter())
                unresolved_reasons.update(reasons)
                status, kinds, expected, metadata = self.expected_dependencies[p]
                modes, missing, mismatch_details = _compare_literals(expected, metadata, row)
                matched = sum(modes.values())
                match_modes.update(modes); mismatch_reasons.update(missing)
                lock_match = _candidate_lock_compatibility(p, metadata, self.expected_dependencies, self.records)
                lock_states.update(lock_match)
                expected_total += len(expected); matched_total += matched
                declaration_kinds.update(kinds)
                if status == 'inspected' and not package_source:
                    status = ('include_only' if kinds.get('include') and set(kinds) <= {'include','include_selected_target','include_unverified_target'} else
                              'no_direct_declarations' if not kinds else 'native_source_missing')
                manifest_states[status] += 1
                detail.update(native_packages_reported=len(row['packages']), unresolved_package_records=row['unresolved_packages'],
                              unresolved_reasons=dict(reasons), declaration_kinds=dict(kinds),
                              dependency_inventory_state=status, expected_literal_identities=len(expected),
                              matched_literal_identities=matched, literal_match_modes=dict(modes),
                              literal_mismatch_reasons=dict(missing), literal_mismatches=mismatch_details,
                              literal_mismatches_truncated=sum(missing.values()) > len(mismatch_details),
                              manifest_sha256=metadata['sha256'], candidate_lock_compatibility=dict(lock_match))
            inventory.add(detail)
            size = len(json.dumps(detail, ensure_ascii=True)) + 1
            if len(details) < MAX_DETAILS and nbytes + size <= (min(MAX_DETAIL_BYTES, 64 * 1024) if inventory.file is not None else MAX_DETAIL_BYTES):
                details.append(detail); nbytes += size
        evidence_kind = ('native_workflow_completion' if self.channels['native_workflow_completion_batches'] else
                         'native_target_inventory' if self.channels['native_target_inventory_batches'] else
                         'native_package_inventory' if self.name == 'osv' and self.channels['native_package_result_batches'] else
                         'finding_locations_only')
        result = {'schema': SCHEMA, 'scanner': self.name, 'evidence_kind': evidence_kind,
                'actual_analysis_coverage': 'not_established', 'rule_level_coverage': 'not_measured',
                'package_coverage': 'not_measured', 'selected': len(self.selected),
                'discovered_files_at_selection': self.discovered, 'discovered_not_selected': self.discovered-len(self.selected),
                'excluded_entries_or_subtrees': self.excluded_entries, 'excluded_subtree_contents': 'not_counted',
                'submission_mode': 'directory_scope' if self.name == 'gitleaks' else 'explicit_paths',
                'submitted_explicit': None if self.name == 'gitleaks' else len(self.submitted),
                'directory_scope_candidates': len(self.submitted) if self.name == 'gitleaks' else None,
                'accepted_batches': self.batches, 'state_counts': {k: counts[k] for k in sorted(STATES)},
                'native_target_reported_count': native_targets, 'finding_path_count': finding_paths,
                'native_packages_reported': package_total if self.name == 'osv' else None,
                'unresolved_package_records': unresolved_total if self.name == 'osv' else None,
                'channels': dict(self.channels), 'diagnostics': dict(self.diagnostics), 'skip_reason_counts': dict(sorted(skip_counts.items())),
                 'details_truncated': len(details) != len(self.selected), 'details': details}
        if self.name == 'osv':
            result['dependency_reconciliation'] = {'expected_literal_identities': expected_total,
                'matched_literal_identities': matched_total, 'unresolved_reasons': dict(unresolved_reasons),
                'declaration_kinds': dict(declaration_kinds), 'manifest_states': dict(manifest_states),
                'literal_match_modes': dict(match_modes), 'literal_mismatch_reasons': dict(mismatch_reasons),
                'candidate_lock_compatibility': dict(lock_states)}
        if inventory.file is not None:
            result['inventory'] = inventory.publish()
        return result


def _verify_inventory(meta, directory, selected):
    from standalone_scope import _open_regular_nofollow
    if (not isinstance(meta, dict) or set(meta) != {'file','sha256','bytes','records','truncated'}
            or not isinstance(meta.get('sha256'), str) or not re.fullmatch(r'[0-9a-f]{64}', meta['sha256'])
            or meta['file'] != f"coverage-{meta['sha256']}.jsonl"
            or type(meta['bytes']) is not int or not 0 <= meta['bytes'] <= MAX_INVENTORY_BYTES
            or type(meta['records']) is not int or not 0 <= meta['records'] <= selected
            or type(meta['truncated']) is not bool or meta['truncated'] != (meta['records'] != selected)):
        return False
    if directory is None:
        return False
    try:
        digest = hashlib.sha256(); size = records = 0
        with _open_regular_nofollow(directory / meta['file']) as stream:
            while chunk := stream.read(65536):
                size += len(chunk)
                if size > meta['bytes']:
                    return False
                digest.update(chunk); records += chunk.count(b'\n')
        return size == meta['bytes'] and records == meta['records'] and digest.hexdigest() == meta['sha256']
    except (OSError, ValueError):
        return False


def current_evidence(execution, scanner, *, current, inventory_directory=None):
    """Only usable, fingerprint-current and report-digest-checked evidence is displayed."""
    if not current or not isinstance(execution, dict):
        return None
    row = execution.get('source_coverage')
    if not isinstance(row, dict) or row.get('schema') != SCHEMA or row.get('scanner') != scanner:
        return None
    counts, selected = row.get('state_counts'), row.get('selected')
    if (not isinstance(counts, dict) or set(counts) != STATES or type(selected) is not int or selected <= 0
            or any(type(v) is not int or v < 0 for v in counts.values()) or sum(counts.values()) != selected
            or selected != execution.get('candidate_count')
            or row.get('accepted_batches') != execution.get('batches_completed')
            or execution.get('batches_completed') != execution.get('batches_planned')
            or row.get('actual_analysis_coverage') != 'not_established'):
        return None
    numeric = ('discovered_files_at_selection', 'discovered_not_selected', 'excluded_entries_or_subtrees',
               'accepted_batches', 'native_target_reported_count', 'finding_path_count')
    if (any(type(row.get(k)) is not int or row[k] < 0 for k in numeric)
            or row['discovered_files_at_selection'] != selected + row['discovered_not_selected']
            or row['native_target_reported_count'] > selected or row['finding_path_count'] > selected
            or row.get('rule_level_coverage') != 'not_measured' or row.get('package_coverage') != 'not_measured'
            or row.get('excluded_subtree_contents') != 'not_counted'
            or type(row.get('details_truncated')) is not bool
            or row.get('evidence_kind') not in {'native_target_inventory', 'native_package_inventory', 'finding_locations_only', 'native_workflow_completion'}):
        return None
    if scanner == 'gitleaks':
        if row.get('submission_mode') != 'directory_scope' or row.get('submitted_explicit') is not None or row.get('directory_scope_candidates') != selected:
            return None
    elif row.get('submission_mode') != 'explicit_paths' or row.get('submitted_explicit') != selected or row.get('directory_scope_candidates') is not None:
        return None
    if scanner == 'osv':
        if any(type(row.get(k)) is not int or row[k] < 0 for k in ('native_packages_reported', 'unresolved_package_records')):
            return None
    elif row.get('native_packages_reported') is not None or row.get('unresolved_package_records') is not None:
        return None
    for key, allowed in (
        ('channels', {'native_target_inventory_batches', 'native_skip_inventory_batches', 'native_package_result_batches', 'native_workflow_completion_batches'}),
        ('diagnostics', {'native_target_inventory_missing', 'native_skip_inventory_missing', 'unattributed_native_skip_records', 'native_skipped_rules_present', 'unattributed_finding_records', 'unattributed_workflow_completion', 'workflow_completion_missing', 'workflow_completion_unverified_log'}),
        ('skip_reason_counts', SKIP_REASONS | {'other_native_skip'}),
    ):
        values = row.get(key)
        if not isinstance(values, dict) or not set(values) <= allowed or any(type(v) is not int or v < 0 for v in values.values()):
            return None
    if row['evidence_kind'] == 'native_workflow_completion' and (scanner != 'zizmor' or not row['channels'].get('native_workflow_completion_batches')):
        return None
    # Summary only: exact path evidence remains in private reports.
    keys = ('schema', 'scanner', 'evidence_kind', 'actual_analysis_coverage', 'rule_level_coverage',
            'package_coverage', 'selected', 'discovered_files_at_selection', 'discovered_not_selected',
            'excluded_entries_or_subtrees', 'excluded_subtree_contents', 'submission_mode', 'submitted_explicit',
            'directory_scope_candidates', 'accepted_batches', 'state_counts', 'native_target_reported_count',
            'finding_path_count', 'native_packages_reported', 'unresolved_package_records', 'channels',
            'diagnostics', 'skip_reason_counts', 'details_truncated')
    result = {k: row.get(k) for k in keys}
    if 'inventory' in row:
        result['inventory'] = row['inventory'] if _verify_inventory(row['inventory'], inventory_directory, selected) else None
        result['inventory_state'] = ('unavailable' if result['inventory'] is None else
                                     'bounded' if row['inventory']['truncated'] else 'complete')
    if scanner == 'osv' and 'dependency_reconciliation' in row:
        dep = row['dependency_reconciliation']
        base = {'expected_literal_identities','matched_literal_identities','unresolved_reasons','declaration_kinds','manifest_states'}
        extension = {'literal_match_modes','literal_mismatch_reasons','candidate_lock_compatibility'}
        if not isinstance(dep, dict) or set(dep) not in (base, base | extension):
            return None
        if extension <= set(dep):
            for key, allowed in [('literal_match_modes', {'exact','numeric_release_equivalent'}),
                                 ('literal_mismatch_reasons', MISMATCH_REASONS), ('candidate_lock_compatibility', LOCK_MATCH_STATES)]:
                values = dep[key]
                if not isinstance(values, dict) or not set(values) <= allowed or any(type(v) is not int or v < 0 for v in values.values()):
                    return None
        for key, allowed in [('unresolved_reasons', DEPENDENCY_REASONS), ('declaration_kinds', DECLARATION_KINDS),
                             ('manifest_states', {'inspected','unsupported_format','manifest_limit','unavailable','include_only','no_direct_declarations','native_source_missing'})]:
            values = dep.get(key)
            if not isinstance(values, dict) or not set(values) <= allowed or any(type(v) is not int or v < 0 for v in values.values()):
                return None
        e, m = dep.get('expected_literal_identities'), dep.get('matched_literal_identities')
        if (type(e) is not int or type(m) is not int or not 0 <= m <= e
                or sum(dep['unresolved_reasons'].values()) != row['unresolved_package_records']
                or sum(dep['manifest_states'].values()) != selected
                or (extension <= set(dep) and (sum(dep['literal_match_modes'].values()) != m
                    or sum(dep['literal_mismatch_reasons'].values()) != e - m))):
            return None
        result['dependency_reconciliation'] = dep
    result['native_evidence_complete'] = not (counts['unknown'] or counts['partial'] or counts['native_skipped']
                                             or counts['finding_evidence_only'] or row.get('unresolved_package_records')
                                             or row['diagnostics'] or has_known_gap(result))
    return result


def native_evidence_available(row):
    return bool(row and (row['channels'] or row['finding_path_count'] or row['state_counts']['partial'] or row['state_counts']['native_skipped']))


def has_known_gap(row):
    """Check-level limitations; independent of full analysis attestation."""
    if not row:
        return False
    c = row['state_counts']
    if c['partial'] or c['native_skipped'] or row.get('unresolved_package_records'):
        return True
    if (c['unknown'] or c['finding_evidence_only'] or row.get('inventory_state') in {'unavailable', 'bounded'}
            or (isinstance(row.get('inventory'), dict) and row['inventory'].get('truncated'))):
        return True
    dep = row.get('dependency_reconciliation', {})
    if (dep.get('expected_literal_identities', 0) != dep.get('matched_literal_identities', 0)
            or any(dep.get('manifest_states', {}).get(key) for key in ('manifest_limit','unavailable','unsupported_format'))):
        return True
    if row['scanner'] == 'zizmor':
        return bool(row['diagnostics'].get('unattributed_workflow_completion') or row['diagnostics'].get('workflow_completion_missing') or row['diagnostics'].get('workflow_completion_unverified_log'))
    if row['scanner'] == 'semgrep':
        return any(row['diagnostics'].get(key, 0) for key in ('native_target_inventory_missing', 'native_skip_inventory_missing', 'native_skipped_rules_present'))
    return False
