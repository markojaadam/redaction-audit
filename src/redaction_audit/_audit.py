"""The audit itself."""

from collections.abc import Hashable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from redaction_audit._automaton import Automaton
from redaction_audit._report import Finding, LimitExceeded, RedactionReport
from redaction_audit._values import (
    MISSING,
    canonical,
    parse_path,
    resolve,
    searchable_strings,
    sensitive_strings,
)

_Record = Mapping[Any, Any]
_Path = tuple[str, ...]


@dataclass(frozen=True)
class _Fields:
    sensitive: dict[str, _Path]
    namespaces: tuple[tuple[str, ...], ...]
    key: str | None
    key_path: _Path


def audit(
    original: Iterable[Mapping[str, Any]],
    redacted: Iterable[Mapping[str, Any]],
    *,
    identity_fields: Sequence[str],
    key: str | None = None,
    positional: bool = False,
    masked_fields: Sequence[str] = (),
    reference_groups: Sequence[Sequence[str]] = (),
    min_leak_length: int = 4,
    max_leak_values: int = 100_000,
    max_records: int = 1_000_000,
    max_examples: int = 5,
) -> RedactionReport:
    """Check declared invariants of ``redacted`` against ``original``.

    Exactly one of ``key`` (an unredacted, unique field used to align rows) or
    ``positional=True`` must be given. ``identity_fields`` are sensitive and must be replaced
    consistently and without collisions; ``masked_fields`` are sensitive but exempt from those
    two checks. Each reference group, a subset of ``identity_fields``, shares one namespace.

    Raises ``TypeError`` or ``ValueError`` for invalid arguments or records, and
    ``LimitExceeded`` when ``max_records`` (per input) or ``max_leak_values`` is exceeded.
    """
    fields = _check_fields(identity_fields, masked_fields, reference_groups, key, positional)
    for name, value, minimum in (
        ("min_leak_length", min_leak_length, 1),
        ("max_leak_values", max_leak_values, 0),
        ("max_records", max_records, 0),
        ("max_examples", max_examples, 0),
    ):
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"{name} must be an int")
        if value < minimum:
            raise ValueError(f"{name} must be at least {minimum}")
    original_iterator = iter(original)
    redacted_iterator = iter(redacted)
    before = _read(original_iterator, "original", max_records)
    after = _read(redacted_iterator, "redacted", max_records)

    findings: list[Finding] = []

    def report(check: str, field: str | None, count: int, rows: Iterable[int]) -> None:
        if count:
            examples = tuple(sorted(set(rows))[:max_examples])
            findings.append(Finding(check, field, count, examples))

    if fields.key is None:
        pairs = [(i, i) for i in range(min(len(before), len(after)))]
        missing = list(range(len(after), len(before)))
        extra = list(range(len(before), len(after)))
    else:
        before_keys, before_unaligned = _index(before, fields.key_path)
        after_keys, after_unaligned = _index(after, fields.key_path)
        duplicates = {
            token
            for index in (before_keys, after_keys)
            for token, rows in index.items()
            if len(rows) > 1
        }
        pairs, missing, extra, duplicated = [], [], [], []
        for token, rows in before_keys.items():
            if token in duplicates:
                duplicated += rows
            elif token in after_keys:
                pairs.append((rows[0], after_keys[token][0]))
            else:
                missing += rows
        for token, rows in after_keys.items():
            if token in duplicates:
                duplicated += rows
            elif token not in before_keys:
                extra += rows
        unaligned = before_unaligned + after_unaligned
        report("duplicate_keys", fields.key, len(duplicated), duplicated)
        report("unaligned_key", fields.key, len(unaligned), unaligned)
    report("missing_rows", None, len(missing), missing)
    report("extra_rows", None, len(extra), extra)

    for field, path in fields.sensitive.items():
        unchanged: list[int] = []
        presence: list[int] = []
        for i, j in pairs:
            old, new = resolve(before[i], path), resolve(after[j], path)
            if (old is MISSING) != (new is MISSING):
                presence.append(i)
            elif old is not MISSING and old is not None and canonical(old) == canonical(new):
                unchanged.append(i)
        report("unchanged", field, len(unchanged), unchanged)
        report("field_presence", field, len(presence), presence)

    for namespace in fields.namespaces:
        forward: dict[Hashable, dict[Hashable, list[int]]] = {}
        backward: dict[Hashable, dict[Hashable, list[int]]] = {}
        for field in namespace:
            path = fields.sensitive[field]
            for i, j in pairs:
                old, new = resolve(before[i], path), resolve(after[j], path)
                if old is MISSING or old is None or new is MISSING:
                    continue
                source, target = canonical(old), canonical(new)
                forward.setdefault(source, {}).setdefault(target, []).append(i)
                backward.setdefault(target, {}).setdefault(source, []).append(i)
        for check, mapping in (("inconsistent", forward), ("collision", backward)):
            bad = [others for others in mapping.values() if len(others) > 1]
            report(
                check,
                namespace[0],
                len(bad),
                (row for others in bad for rows in others.values() for row in rows),
            )

    leaks, short = _leaks(before, after, fields.sensitive, min_leak_length, max_leak_values)
    for field, leaked_rows in leaks.items():
        report("leak", field, len(leaked_rows), leaked_rows)

    if before or after:
        declared = dict(fields.sensitive)
        if fields.key is not None:
            declared[fields.key] = fields.key_path
        for field, path in declared.items():
            if all(resolve(r, path) is MISSING for records in (before, after) for r in records):
                report("unknown_field", field, 1, ())

    findings.sort(key=lambda f: (f.check, f.field or ""))
    return RedactionReport(len(before), len(after), len(pairs), tuple(findings), short)


def _check_fields(
    identity_fields: Sequence[str],
    masked_fields: Sequence[str],
    reference_groups: Sequence[Sequence[str]],
    key: str | None,
    positional: bool,
) -> _Fields:
    if not isinstance(positional, bool):
        raise TypeError("positional must be a bool")
    if (key is None) != positional:
        raise ValueError("pass exactly one of key or positional=True")
    key_path = () if key is None else parse_path(key)

    identity = _strings(identity_fields, "identity_fields")
    masked = _strings(masked_fields, "masked_fields")
    sensitive: dict[str, _Path] = {}
    for field in (*identity, *masked):
        if field in sensitive:
            raise ValueError("a field is declared more than once in identity or masked fields")
        sensitive[field] = parse_path(field)
    if not sensitive:
        raise ValueError("declare at least one identity or masked field")
    if key is not None and key in sensitive:
        raise ValueError("key must stay unredacted, so it cannot be an identity or masked field")

    if isinstance(reference_groups, str) or not isinstance(reference_groups, Sequence):
        raise TypeError("reference_groups must be a sequence of sequences of str")
    namespaces: list[tuple[str, ...]] = []
    grouped: set[str] = set()
    for group in reference_groups:
        members = _strings(group, "each reference group")
        if not members:
            raise ValueError("reference groups must not be empty")
        for field in members:
            if field not in identity:
                raise ValueError("reference group fields must be listed in identity_fields")
            if field in grouped:
                raise ValueError("a field may be in only one reference group")
            grouped.add(field)
        namespaces.append(members)
    namespaces += [(field,) for field in identity if field not in grouped]
    return _Fields(sensitive, tuple(namespaces), key, key_path)


def _strings(value: Sequence[str], name: str) -> tuple[str, ...]:
    if isinstance(value, str) or not isinstance(value, Sequence):
        raise TypeError(f"{name} must be a sequence of str, not a single str")
    items = tuple(value)
    if not all(isinstance(item, str) for item in items):
        raise TypeError(f"{name} must contain only str")
    return items


def _read(records: Iterable[_Record], name: str, limit: int) -> list[_Record]:
    result: list[_Record] = []
    for record in records:
        if len(result) >= limit:
            raise LimitExceeded(f"{name} has more than max_records={limit} records")
        if not isinstance(record, Mapping):
            raise TypeError(f"{name} row {len(result)} is not a mapping")
        result.append(record)
    return result


def _index(records: list[_Record], path: _Path) -> tuple[dict[Hashable, list[int]], list[int]]:
    """Group row numbers by key; also return the rows whose key is missing or null."""
    index: dict[Hashable, list[int]] = {}
    unaligned: list[int] = []
    for row, record in enumerate(records):
        value = resolve(record, path)
        if value is MISSING or value is None:
            unaligned.append(row)
        else:
            index.setdefault(canonical(value), []).append(row)
    return index, unaligned


def _leaks(
    before: list[_Record],
    after: list[_Record],
    sensitive: dict[str, _Path],
    min_length: int,
    max_values: int,
) -> tuple[dict[str, set[int]], int]:
    """Return redacted row numbers leaking each field's values, and the short-value count."""
    owners: dict[str, set[str]] = {}
    for record in before:
        for field, path in sensitive.items():
            value = resolve(record, path)
            if value is MISSING:
                continue
            for text in sensitive_strings(value):
                if text not in owners:
                    if len(owners) >= max_values:
                        raise LimitExceeded(
                            f"more than max_leak_values={max_values} distinct sensitive values"
                        )
                    owners[text] = set()
                owners[text].add(field)

    patterns = [text for text in owners if len(text) >= min_length]
    automaton = Automaton(patterns)
    leaks: dict[str, set[int]] = {field: set() for field in sensitive}
    for row, record in enumerate(after):
        found: set[int] = set()
        exact: set[str] = set()
        for text in searchable_strings(record):
            automaton.search(text, found)
            if text and len(text) < min_length and text in owners:
                exact.add(text)
        for text in (*exact, *(patterns[i] for i in found)):
            for field in owners[text]:
                leaks[field].add(row)
    return leaks, len(owners) - len(patterns)
