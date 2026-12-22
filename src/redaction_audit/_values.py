"""Field paths and traversal of record values.

All traversals are iterative so that deeply nested input cannot exhaust the stack.
"""

from collections.abc import Hashable, Iterator, Mapping
from typing import Any, Final, cast

MISSING: Final = object()
_CONTAINERS = (Mapping, list, tuple, set, frozenset)


def parse_path(path: object) -> tuple[str, ...]:
    """Split a dot-separated path; ``\\`` escapes ``.``, ``[``, ``]`` and ``\\``."""
    if not isinstance(path, str):
        raise TypeError("field paths must be str")
    segments: list[str] = []
    current: list[str] = []
    chars = iter(path)
    for char in chars:
        if char == "\\":
            escaped = next(chars, "")
            if escaped not in (".", "[", "]", "\\"):
                raise ValueError("field path has an invalid escape")
            current.append(escaped)
        elif char == ".":
            segments.append("".join(current))
            current = []
        elif char in "[]":
            raise ValueError("field paths do not support '[' or ']' (escape literal brackets)")
        else:
            current.append(char)
    segments.append("".join(current))
    if not all(segments):
        raise ValueError("field path is empty or has an empty segment")
    return tuple(segments)


def resolve(record: Mapping[Any, Any], path: tuple[str, ...]) -> Any:
    """Return the value at ``path``, or ``MISSING``."""
    value: Any = record
    for segment in path:
        if not isinstance(value, Mapping) or segment not in value:
            return MISSING
        value = value[segment]
    return value


def canonical(value: object) -> Hashable:
    """Return a hashable, type-strict form of ``value``.

    Containers become a flat prefix encoding, so comparing or hashing the result never recurses.
    """
    out: list[Hashable] = []
    # Holding the objects keeps a lazy mapping's temporary children from reusing an open id.
    open_ids: dict[int, Any] = {}
    # (True, id) marks the end of a container; (False, value) is a value still to encode.
    stack: list[tuple[bool, Any]] = [(False, value)]
    while stack:
        closing, item = stack.pop()
        if closing:
            del open_ids[item]
            continue
        if not isinstance(item, (Mapping, list, tuple)):
            out.append(_scalar_token(item))
            continue
        if id(item) in open_ids:
            raise ValueError("a record value contains a reference cycle")
        open_ids[id(item)] = item
        stack.append((True, id(item)))
        if isinstance(item, Mapping):
            keys = sorted(item, key=lambda k: (type(k).__qualname__, repr(k)))
            out.append(("map", len(keys)))
            for key in reversed(keys):
                stack.append((False, item[key]))
                stack.append((False, key))
        else:
            out.append(("list" if isinstance(item, list) else "tuple", len(item)))
            stack.extend((False, child) for child in reversed(item))
    return tuple(out)


def _scalar_token(value: Any) -> Hashable:
    if value is None:
        return ("null",)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int):
        return ("int", value)
    if isinstance(value, float):
        # NaN is unequal to itself; a NaN left in place must still count as unchanged.
        return ("float", value) if value == value else ("nan",)
    if isinstance(value, str):
        return ("str", value)
    if isinstance(value, (set, frozenset)):
        return ("set", frozenset(canonical(member) for member in value))
    try:
        hash(value)
    except Exception:
        raise TypeError(f"unsupported unhashable value of type {type(value).__name__}") from None
    return cast(Hashable, ("other", type(value), value))


def sensitive_strings(value: object) -> Iterator[str]:
    """Yield ``str()`` of every scalar in ``value`` except ``None`` and ``bool``."""
    seen: dict[int, Any] = {}  # holds the objects so that their ids stay unique
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if item is None or isinstance(item, bool):
            continue
        if isinstance(item, _CONTAINERS):
            if id(item) not in seen:
                seen[id(item)] = item
                stack.extend(item.values() if isinstance(item, Mapping) else item)
            continue
        yield _text(item)


def searchable_strings(record: Mapping[Any, Any]) -> Iterator[str]:
    """Yield the text of every key and scalar in ``record`` except ``None`` and ``bool``.

    Scalars of any type are converted, as the original values are: a sensitive UUID, date or
    ``Decimal`` left in the output must be found. Objects without their own text form are
    skipped, because the default one is only a type name and a memory address.
    """
    seen: dict[int, Any] = {}  # holds the objects so that their ids stay unique
    stack: list[Any] = [record]
    while stack:
        item = stack.pop()
        if item is None or isinstance(item, bool):
            continue
        if not isinstance(item, _CONTAINERS):
            kind = type(item)
            text_forms = (cast(object, kind.__str__), cast(object, kind.__repr__))
            if text_forms != (object.__str__, object.__repr__):
                yield _text(item)
        elif id(item) not in seen:
            seen[id(item)] = item
            if isinstance(item, Mapping):
                for key, child in item.items():
                    stack.append(key)
                    stack.append(child)
            else:
                stack.extend(item)


def _text(value: object) -> str:
    try:
        # For subclasses such as str or int enums, use the underlying value, which is what a
        # serializer writes, not an overridden ``__str__`` like ``Color.RED``.
        if isinstance(value, str):
            return str.__str__(value)
        if isinstance(value, int):
            return int.__repr__(value)
        if isinstance(value, float):
            return float.__repr__(value)
        return str(value)
    except Exception:
        # The original message could quote the value, so it is dropped.
        raise TypeError(f"cannot convert a {type(value).__name__} value to text") from None
