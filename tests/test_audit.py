import json
import re
from collections import deque
from collections.abc import Iterator, Mapping
from datetime import date
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from redaction_audit import Finding, LimitExceeded, RedactionReport, audit

Rows = list[dict[str, Any]]


def run(original: Rows, redacted: Rows, **kwargs: Any) -> RedactionReport:
    kwargs.setdefault("identity_fields", ["email"])
    if "key" not in kwargs:
        kwargs.setdefault("positional", True)
    return audit(original, redacted, **kwargs)


def found(report: RedactionReport) -> dict[tuple[str, str | None], Finding]:
    return {(f.check, f.field): f for f in report.findings}


def emails(*values: Any) -> Rows:
    return [{"email": v} for v in values]


def test_ac01_example() -> None:
    report = run(emails("a@x.test", "b@x.test", "a@x.test"), emails("u1", "u1", "u2"))
    assert report.findings == (
        Finding("collision", "email", 1, (0, 1)),
        Finding("inconsistent", "email", 1, (0, 2)),
    )
    assert not report.passed


def test_ac02_consistent_pseudonyms_and_reference_group() -> None:
    original = [
        {"id": "alice.test", "boss": "carol.test"},
        {"id": "carol.test", "boss": "alice.test"},
    ]
    good = [{"id": "p1", "boss": "p2"}, {"id": "p2", "boss": "p1"}]
    options: dict[str, Any] = {
        "identity_fields": ["id", "boss"],
        "reference_groups": [["id", "boss"]],
    }
    assert run(original, good, **options).passed
    broken = [{"id": "p1", "boss": "p2"}, {"id": "p2", "boss": "p9"}]
    assert found(run(original, broken, **options)) == {
        ("inconsistent", "id"): Finding("inconsistent", "id", 1, (0, 1))
    }
    # Without the group each field is its own namespace, so the break is invisible.
    assert run(original, broken, identity_fields=["id", "boss"]).passed


def test_ac03_unchanged_and_leaks_in_text_and_keys() -> None:
    original = emails("a@x.test", "b@x.test", "c@x.test")
    redacted: Rows = [
        {"email": "a@x.test"},
        {"email": "u2", "note": ["mail from a@x.test today"]},
        {"email": "u3", "meta": {"b@x.test": 1}},
    ]
    report = run(original, redacted)
    assert found(report) == {
        ("unchanged", "email"): Finding("unchanged", "email", 1, (0,)),
        ("leak", "email"): Finding("leak", "email", 3, (0, 1, 2)),
    }


def test_ac04_masked_field_has_no_collision() -> None:
    original = [{"name": "Alice Test"}, {"name": "Bob Test"}]
    redacted = [{"name": "[REDACTED]"}, {"name": "[REDACTED]"}]
    assert run(original, redacted, identity_fields=[], masked_fields=["name"]).passed
    assert ("collision", "name") in found(run(original, redacted, identity_fields=["name"]))


def test_ac05_key_alignment() -> None:
    original: Rows = [
        {"n": 1, "email": "a@x.test"},
        {"n": 2, "email": "b@x.test"},
        {"n": 3, "email": "c@x.test"},
        {"n": 4, "email": "d@x.test"},
    ]
    redacted: Rows = [
        {"n": 4, "email": "u4"},
        {"n": 2, "email": "u2"},
        {"n": 2, "email": "b@x.test"},
        {"n": 9, "email": "u9"},
        {"n": 1, "email": "u1"},
        {"email": "u0"},
        {"n": None, "email": "u0b"},
    ]
    report = run(original, redacted, key="n")
    assert found(report) == {
        ("duplicate_keys", "n"): Finding("duplicate_keys", "n", 3, (1, 2)),
        ("extra_rows", None): Finding("extra_rows", None, 1, (3,)),
        ("missing_rows", None): Finding("missing_rows", None, 1, (2,)),
        ("unaligned_key", "n"): Finding("unaligned_key", "n", 2, (5, 6)),
        # Leaks are searched even in rows excluded from field checks.
        ("leak", "email"): Finding("leak", "email", 1, (2,)),
    }
    assert report.aligned_rows == 2
    assert (report.original_rows, report.redacted_rows) == (4, 7)


def test_ac05_keys_are_type_strict() -> None:
    report = run([{"n": 1, "email": "a@x.test"}], [{"n": 1.0, "email": "u"}], key="n")
    assert [f.check for f in report.findings] == ["extra_rows", "missing_rows"]


def test_positional_missing_and_extra() -> None:
    short = run(emails("a@x.test", "b@x.test"), emails("u"))
    assert short.findings == (Finding("missing_rows", None, 1, (1,)),)
    long = run(emails("a@x.test"), emails("u", "v"))
    assert long.findings == (Finding("extra_rows", None, 1, (1,)),)


def test_ac06_no_values_in_output() -> None:
    canary = "CANARY-7f3a@x.test"
    original = [{"k": "CANARYKEY", "email": canary}, {"k": "CANARYKEY", "email": canary}]
    redacted = [{"k": "CANARYKEY", "email": canary, "CANARYOTHER": canary}]
    report = run(original, redacted, key="k")
    assert report.findings
    for text in (report.to_json(), repr(report)):
        assert "CANARY" not in text


class Explodes:
    def __str__(self) -> str:
        raise RuntimeError("CANARY")


class Unhashable:
    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        return "CANARY"


@pytest.mark.parametrize(
    ("original", "redacted", "kwargs"),
    [
        ([{"email": Explodes()}], [{"email": "u"}], {}),
        ([{"email": Unhashable()}], [{"email": "u"}], {}),
        (["CANARY"], [], {}),
        ([], ["CANARY"], {}),
        ([{"email": "CANARY"}], [{"email": "u"}], {"max_leak_values": 0}),
        ([], [], {"identity_fields": ["CANARY[]"]}),
        ([], [], {"identity_fields": ["CANARY", "CANARY"]}),
    ],
)
def test_ac06_no_values_in_errors(original: Any, redacted: Any, kwargs: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError)) as excinfo:
        run(original, redacted, **kwargs)
    assert "CANARY" not in str(excinfo.value)
    assert excinfo.value.__suppress_context__ or excinfo.value.__context__ is None


@pytest.mark.parametrize(
    ("kwargs", "error"),
    [
        ({"positional": False}, ValueError),
        ({"key": "n", "positional": True}, ValueError),
        ({"positional": 1}, TypeError),
        ({"key": "email"}, ValueError),
        ({"key": ""}, ValueError),
        ({"identity_fields": "email"}, TypeError),
        ({"identity_fields": [1]}, TypeError),
        ({"identity_fields": []}, ValueError),
        ({"identity_fields": ["a..b"]}, ValueError),
        ({"identity_fields": ["a[].b"]}, ValueError),
        ({"identity_fields": ["a\\x"]}, ValueError),
        ({"identity_fields": ["a\\"]}, ValueError),
        ({"masked_fields": ["email"]}, ValueError),
        ({"masked_fields": "name"}, TypeError),
        ({"reference_groups": "email"}, TypeError),
        ({"reference_groups": ["email"]}, TypeError),
        ({"reference_groups": [[]]}, ValueError),
        ({"reference_groups": [["other"]]}, ValueError),
        ({"reference_groups": [["email"], ["email"]]}, ValueError),
        ({"min_leak_length": 0}, ValueError),
        ({"min_leak_length": True}, TypeError),
        ({"max_leak_values": -1}, ValueError),
        ({"max_records": 1.5}, TypeError),
        ({"max_examples": -1}, ValueError),
    ],
)
def test_ac07_argument_validation(kwargs: dict[str, Any], error: type[Exception]) -> None:
    def untouched() -> Any:
        raise AssertionError("input was consumed")
        yield

    options: dict[str, Any] = {"identity_fields": ["email"], **kwargs}
    if "key" not in options:
        options.setdefault("positional", True)
    with pytest.raises(error):
        audit(untouched(), untouched(), **options)


def test_ac07_limits() -> None:
    two = emails("a@x.test", "b@x.test")
    assert run(two, emails("u", "v"), max_records=2, max_leak_values=2).passed
    with pytest.raises(LimitExceeded):
        run(two, [], max_records=1)
    with pytest.raises(LimitExceeded):
        run([], two, max_records=1)
    with pytest.raises(LimitExceeded):
        run(two, [], max_leak_values=1)
    report = run(emails(*["a@x.test"] * 9), emails(*["a@x.test"] * 9), max_examples=2)
    assert found(report)[("unchanged", "email")] == Finding("unchanged", "email", 9, (0, 1))
    assert run(two, two, max_examples=0).findings[0].example_rows == ()


def test_ac07_determinism_and_single_consumption() -> None:
    original = [{"email": {"a@x.test", "b@x.test", "c@x.test"}, "s": "d@x.test"}] * 3
    redacted = [{"email": "u", "s": {"a@x.test", "d@x.test", "zz"}}] * 3
    reports = [
        audit(iter(original), iter(redacted), identity_fields=["s", "email"], positional=True)
        for _ in range(2)
    ]
    assert reports[0].to_json() == reports[1].to_json()
    data = json.loads(reports[0].to_json())
    assert data["schema_version"] == 1
    assert data["tool"] == "redaction-audit"
    assert [(f["check"], f["field"]) for f in data["findings"]] == sorted(
        (f["check"], f["field"]) for f in data["findings"]
    )


def test_empty_input() -> None:
    report = run([], [])
    assert report.passed
    assert report.aligned_rows == 0


def test_iterable_errors_propagate() -> None:
    def broken() -> Any:
        yield {"email": "a@x.test"}
        raise KeyError("source failed")

    with pytest.raises(KeyError, match="source failed"):
        audit(broken(), [], identity_fields=["email"], positional=True)


@pytest.mark.parametrize(
    ("value", "other"),
    [(1, 1.0), (1, True), (1.0, "1.0"), ([1], (1,)), ([[1], 2], [[1, 2]]), ({1}, [1])],
)
def test_unchanged_is_type_strict(value: Any, other: Any) -> None:
    assert "unchanged" not in {
        f.check for f in run(emails(value), emails(other), min_leak_length=50).findings
    }


@pytest.mark.parametrize(
    "value",
    [float("nan"), {"b": [1, None], "a": {"x"}}, b"raw", None.__class__],
)
def test_unchanged_structured_values(value: Any) -> None:
    assert ("unchanged", "email") in found(run(emails(value), emails(value)))


def test_null_and_missing() -> None:
    assert run(emails(None, None), emails(None, "u")).passed
    report = run([{"email": "a@x.test"}, {}], [{}, {"email": "u"}])
    assert report.findings == (Finding("field_presence", "email", 2, (0, 1)),)
    # A null replacement of an identity field is a replacement like any other.
    assert found(run(emails("a@x.test", "b@x.test"), emails(None, None))) == {
        ("collision", "email"): Finding("collision", "email", 1, (0, 1))
    }


def test_nested_and_escaped_paths() -> None:
    original = [{"user": {"e.mail[0]": "a@x.test"}}]
    report = run(original, original, identity_fields=["user.e\\.mail\\[0\\]"])
    assert {f.check for f in report.findings} == {"leak", "unchanged"}
    # A path running into a non-object is missing; here it is missing everywhere.
    report = run([{"user": None}], [{"user": "u"}], identity_fields=["user.email"])
    assert report.findings == (Finding("unknown_field", "user.email", 1, ()),)


def test_short_values_need_a_whole_leaf() -> None:
    original = [{"a": "Bo"}, {"a": 7}, {"a": True}, {"a": ""}]
    clean = [{"a": "p1", "t": "Bob 77 True"}, {"a": "p2"}, {"a": "p3"}, {"a": "p4", "t": ""}]
    report = run(original, clean, identity_fields=["a"])
    assert report.passed
    assert report.short_values == 3
    dirty = [{"a": "p1", "t": "Bo"}, {"a": "p2", "7": 0}, {"a": "p3"}, {"a": "p4"}]
    assert run(original, dirty, identity_fields=["a"]).findings == (
        Finding("leak", "a", 2, (0, 1)),
    )


def test_leak_sources_and_targets() -> None:
    original = [{"a": {"deep": ["secret-one", 123456]}, "b": "secret-one"}]
    redacted: Rows = [{"a": "u", "b": "v", "t": ("id=123456",), 9: None, None: "secret-one"}]
    report = run(original, redacted, identity_fields=[], masked_fields=["a", "b"])
    assert report.findings == (Finding("leak", "a", 1, (0,)), Finding("leak", "b", 1, (0,)))


@pytest.mark.parametrize(
    ("value", "leaf"),
    [
        (123456, 123456),
        ("123456", 123456),
        (3456, 9345678),
        (12.5, 12.5),
        ("12.5", 12.5),
        (42, 42),
    ],
)
def test_numeric_leaves_are_searched(value: Any, leaf: Any) -> None:
    report = run([{"a": value}], [{"a": "u", "n": [leaf]}], identity_fields=["a"])
    assert report.findings == (Finding("leak", "a", 1, (0,)),)


def test_short_numbers_need_a_whole_leaf_and_bools_are_ignored() -> None:
    assert run([{"a": 42}], [{"a": "u", "n": 1421}], identity_fields=["a"]).passed
    assert run([{"a": "True"}], [{"a": "u", "flag": True}], identity_fields=["a"]).passed


def test_unknown_field() -> None:
    rows = emails("a@x.test")
    report = run(rows, emails("u"), identity_fields=["email", "emial"], masked_fields=["x.y"])
    assert report.findings == (
        Finding("unknown_field", "emial", 1, ()),
        Finding("unknown_field", "x.y", 1, ()),
    )
    assert not report.passed
    # One empty input is enough for the check to apply; two empty inputs pass.
    for original, redacted in ((rows, []), ([], rows)):
        report = run(original, redacted, identity_fields=["nope"])
        assert ("unknown_field", "nope") in found(report)
    assert run([], [], identity_fields=["nope"]).passed
    # Present anywhere, even as null or on one side only, is known.
    for original, redacted in (([{"a": None}], [{}]), ([{}], [{"a": "u"}])):
        assert ("unknown_field", "a") not in found(run(original, redacted, identity_fields=["a"]))


def test_unknown_key() -> None:
    report = run(emails("a@x.test"), emails("u"), key="nope")
    assert ("unknown_field", "nope") in found(report)


def test_overlapping_patterns() -> None:
    original = [{"a": v} for v in ["abcde", "bcde", "cdex", "zzzz"]]
    redacted = [{"a": "1", "t": "abcdex abcdex"}, {"a": "2"}, {"a": "3"}, {"a": "4"}]
    report = run(original, redacted, identity_fields=["a"])
    assert report.findings == (Finding("leak", "a", 1, (0,)),)


def test_deep_and_cyclic_values() -> None:
    deep: Any = "a@x.test"
    for _ in range(100_000):
        deep = [deep]
    assert {f.check for f in run(emails(deep), emails(deep)).findings} == {"leak", "unchanged"}
    cycle: list[Any] = []
    cycle.append(cycle)
    with pytest.raises(ValueError, match="cycle"):
        run(emails(cycle), emails(cycle))


def test_inputs_are_not_modified() -> None:
    original = [{"email": ["a@x.test"]}]
    redacted = [{"email": ["u"]}]
    run(original, redacted)
    assert original == [{"email": ["a@x.test"]}]
    assert redacted == [{"email": ["u"]}]


def test_readme_quickstart() -> None:
    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    match = re.search(r"```python\n(.*?)```", readme, re.DOTALL)
    assert match
    exec(compile(match.group(1), "README.md", "exec"), {})


@pytest.mark.parametrize(
    "value",
    [
        UUID("12345678-1234-5678-1234-567812345678"),
        date(1990, 5, 17),
        Decimal("12345.67"),
    ],
)
def test_leaked_objects_are_found(value: Any) -> None:
    for leaf in (value, str(value)):
        for note in ([leaf], {leaf: 1}):
            report = run([{"a": value}], [{"a": "u", "n": note}], identity_fields=["a"])
            assert report.findings == (Finding("leak", "a", 1, (0,)),)


@pytest.mark.parametrize("leaf", [b"alice@x.test", deque(["alice@x.test"])])
def test_leaks_inside_other_types_are_found(leaf: Any) -> None:
    report = run(emails("alice@x.test"), [{"email": "u", "n": leaf}])
    assert report.findings == (Finding("leak", "email", 1, (0,)),)


class Text(str, Enum):  # noqa: UP042 - str() differs from the value
    MAIL = "alice@x.test"


class Number(int, Enum):
    ID = 987654


@pytest.mark.parametrize("member", [Text.MAIL, Number.ID])
def test_enum_subclasses_use_their_value(member: Any) -> None:
    raw = "alice@x.test" if isinstance(member, str) else 987654
    for old, leaf in ((member, raw), (raw, member)):
        report = run([{"a": old}], [{"a": "u", "n": leaf}], identity_fields=["a"])
        assert report.findings == (Finding("leak", "a", 1, (0,)),)


def test_opaque_objects_are_not_searched() -> None:
    report = run([{"a": "object"}], [{"a": "u", "n": object()}], identity_fields=["a"])
    assert report.passed


class Lazy(Mapping[str, Any]):
    """Builds new nested objects on every access."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.data = data

    def __getitem__(self, key: str) -> Any:
        value = self.data[key]
        if isinstance(value, dict):
            return Lazy(value)
        return [list(v) for v in value] if isinstance(value, list) else value

    def __iter__(self) -> Iterator[str]:
        return iter(self.data)

    def __len__(self) -> int:
        return len(self.data)


def test_lazy_mappings_are_searched_completely() -> None:
    for size in range(1, 30):
        for position in range(size):
            data: dict[str, Any] = {
                f"k{i}": {"q": [["secret-1" if i == position else "clean"]]} for i in range(size)
            }
            report = run([{"a": "secret-1"}], [Lazy({"a": "u", **data})], identity_fields=["a"])
            assert not report.passed, (size, position)
