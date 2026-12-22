"""Result objects. They hold counts, field paths and row indices, never input values."""

import json
from dataclasses import dataclass
from typing import Any


class LimitExceeded(ValueError):
    """A documented hard limit was exceeded."""


@dataclass(frozen=True)
class Finding:
    """One failed check for one field (``None`` for ``missing_rows`` and ``extra_rows``)."""

    check: str
    field: str | None
    count: int
    example_rows: tuple[int, ...]


@dataclass(frozen=True)
class RedactionReport:
    """Outcome of :func:`redaction_audit.audit`."""

    original_rows: int
    redacted_rows: int
    aligned_rows: int
    findings: tuple[Finding, ...]
    skipped_short_values: int

    @property
    def passed(self) -> bool:
        """True when no check produced a finding."""
        return not self.findings

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation."""
        return {
            "schema_version": 1,
            "tool": "redaction-audit",
            "passed": self.passed,
            "original_rows": self.original_rows,
            "redacted_rows": self.redacted_rows,
            "aligned_rows": self.aligned_rows,
            "skipped_short_values": self.skipped_short_values,
            "findings": [
                {
                    "check": f.check,
                    "field": f.field,
                    "count": f.count,
                    "example_rows": list(f.example_rows),
                }
                for f in self.findings
            ],
        }

    def to_json(self) -> str:
        """Serialize :meth:`to_dict` deterministically."""
        return json.dumps(
            self.to_dict(), sort_keys=True, ensure_ascii=False, indent=2, allow_nan=False
        )
