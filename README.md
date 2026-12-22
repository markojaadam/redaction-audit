# redaction-audit

Verify specified invariants of a redacted dataset against its original.

A redaction or pseudonymization job ran. Did sensitive values survive, and are the replacements
consistent? `redaction-audit` compares the original records with the output, independently of
the tool that produced it. It does not redact anything.

## Install

    pip install redaction-audit

Python 3.11 or newer, no runtime dependencies.

## Quickstart

```python
from redaction_audit import audit

original = [{"email": "a@x.test"}, {"email": "b@x.test"}, {"email": "a@x.test"}]
redacted = [{"email": "u1"}, {"email": "u1"}, {"email": "u2"}]

report = audit(original, redacted, identity_fields=["email"], positional=True)

assert not report.passed
assert [(f.check, f.field, f.count, f.example_rows) for f in report.findings] == [
    ("collision", "email", 1, (0, 1)),
    ("inconsistent", "email", 1, (0, 2)),
]
print(report.to_json())
```

## Usage

```
audit(original, redacted, *, identity_fields, key=None, positional=False,
      masked_fields=(), reference_groups=(), min_leak_length=4,
      max_leak_values=100_000, max_records=1_000_000, max_examples=5)
```

`original` and `redacted` are iterables of mappings, each consumed once.

- Pass exactly one of `key` (a field left unredacted and unique, used to align rows) or
  `positional=True` (align by row order).
- `identity_fields` are sensitive; equal originals must get equal replacements and different
  originals different replacements.
- `masked_fields` are sensitive too, but exempt from the consistency and collision checks, so
  a constant such as `[REDACTED]` is fine.
- `reference_groups` are lists of identity fields that share one namespace, for example
  `[["user_id", "manager_id"]]`. A field may be in only one group.
- At least one identity or masked field is required. No field may be listed twice, and `key`
  may not be one of them.

Field paths are dot-separated object keys (`user.email`). Escape a literal `.`, `[`, `]` or `\`
with `\`. Array syntax (`[]`) is not supported. A path that runs into a missing key or a
non-object value counts as missing.

## Checks

| check | meaning | `field` | `count` | `example_rows` index into |
|---|---|---|---|---|
| `missing_rows` | original row with no redacted row | `None` | rows | original |
| `extra_rows` | redacted row with no original row | `None` | rows | redacted |
| `duplicate_keys` | rows whose key repeats in either input | key | rows, both inputs added | the input each row came from |
| `unaligned_key` | key missing or null | key | rows, both inputs added | the input each row came from |
| `unchanged` | replacement equals the non-null original, type included | field | aligned rows | original |
| `field_presence` | field present on one side only | field | aligned rows | original |
| `leak` | an original value of this field appears in a redacted record | field | redacted rows | redacted |
| `unknown_field` | a declared field or `key` is in no record of either input, and the inputs are not both empty | field | always 1 | none (empty) |
| `inconsistent` | one original has several replacements | field or group | distinct originals | original |
| `collision` | several originals share one replacement | field or group | distinct replacements | original |

For a reference group, `field` is the first field listed in the group.

`duplicate_keys` and `unaligned_key` rows are left out of `unchanged`, `field_presence`,
`inconsistent` and `collision`. The `leak` check always uses every original row and searches
every redacted row. `duplicate_keys` and `unaligned_key` merge the row indices of both inputs,
so an index there does not say which input it belongs to.

Comparison is type-strict: `1`, `1.0`, `True` and `"1"` differ. A null or missing original is
exempt from `unchanged`, `inconsistent` and `collision`. A null replacement in an identity field
is an ordinary replacement, so two originals both replaced by null collide.

### Leak search

Every scalar under a sensitive field in the original (including values nested in objects and
arrays, not their keys) is converted with `str()`. `None` and booleans are ignored, and empty
strings are never searched (one still counts in `short_values`). The redacted records are
searched in all keys and values at any depth, converted the same way, so numbers, UUIDs, dates
and `Decimal` values are searched too. Objects that define neither `__str__` nor `__repr__` are
not searched. Subclasses of `str`, `int` and `float` (such as string enums) use the underlying
value. Mappings, lists, tuples and sets are traversed; any other object, including other
container types, is one value whose text is its `str()`.

- values of at least `min_leak_length` characters match as substrings;
- shorter values match only the whole text of a key or value.

## Report

`audit` returns a `RedactionReport`; `to_dict()` and `to_json()` serialize it.

| attribute | meaning |
|---|---|
| `original_rows`, `redacted_rows` | records read from each input |
| `aligned_rows` | row pairs compared field by field |
| `findings` | tuple of `Finding(check, field, count, example_rows)`, sorted by `(check, field)` |
| `passed` | true when there are no findings |
| `short_values` | distinct sensitive strings shorter than `min_leak_length`, matched only against the whole text of a key or value (the empty string is counted but never matched) |

`to_dict()` also has `schema_version` (1) and `tool`. Row indices are 0-based; `example_rows`
holds at most `max_examples` of them, smallest first. There are no ratios. The report and the
library's error messages contain no input values, keys, hashes or value lengths. They do contain
the field paths you declared. Exceptions raised by your own iterables or mapping classes pass
through unchanged.

## Limitations

- It does not prove anonymity, compliance or complete PII detection.
- Only declared fields are sources of sensitive values. It does not redact.
- `unknown_field` only catches paths found nowhere. A wrong path that exists in some record is
  not detected.
- Two empty inputs pass. Check `aligned_rows` as well as `passed`.
- The leak search is exact and case-sensitive: re-encoded, reformatted, truncated or hashed
  values are not found, nor are values split across several strings. An original `bytes`
  value is compared as `b'...'`, so it does not match the decoded text. Numbers are compared as
  their `str()` text, so an original string `"007"` does not match the number `7`.
- Short or common values, digits inside unrelated numbers, or values equal to a key name can
  produce leak findings that are coincidences.

## Alternatives

`py-data-cloak`, PAMOLA and `dbmask` perform masking or discovery, pyCANON computes anonymity
metrics, and PII scanners look for sensitive data. This package only verifies an output against
its original.

## Complexity and limits

Both inputs are held in memory. The leak search builds one Aho-Corasick automaton and takes
time proportional to the total redacted text, the total sensitive value text and the matches;
the other checks are linear in the size of the declared values per field (mapping keys are
sorted for comparison). Automaton memory grows with the total length of the distinct values.

`LimitExceeded` (a `ValueError`) is raised when either input has more than `max_records`
records, or the original has more than `max_leak_values` distinct sensitive strings. Nothing is
silently truncated except `example_rows`. A record value that contains a reference cycle raises
`ValueError` when it has to be compared.
