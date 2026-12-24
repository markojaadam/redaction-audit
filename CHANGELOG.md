# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0, minor releases may break the API.

## 0.1.2 - 2026-12-24

- Package metadata: added links to the repository, issues and changelog. No code changes.

## 0.1.1 - 2026-12-22

### Fixed

- The leak search now covers every value in the redacted records. Previously only strings and
  `int`/`float` were searched, so a surviving UUID, date, `Decimal`, `bytes` or other object was
  not reported and the audit could pass. Converting such a value to text can now raise
  `TypeError`.
- Subclasses of `str`, `int` and `float`, such as string enums, are searched by their underlying
  value instead of an overridden `__str__`.
- Leaks could be missed, or a false reference cycle reported, for custom mappings that build
  nested objects on each access.

## 0.1.0 - 2026-12-22

- Initial release: `audit()` with alignment, unchanged-value, field-presence, leak,
  consistency, collision and unknown-field checks.
