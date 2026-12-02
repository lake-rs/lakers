# Changelog

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

* Now producing wheels for Python 3.15.

### Removed

* No longer producing wheels for Python 3.10 (end of life since October 2026); `requires-python` is now `>=3.11`.

## lakers-python-v0.6.2

### Changed

* EAD parsing was fixed: it previously misrepresented EAD items after value-less EAD items.
* Log messages from the lakers-shared crate are now available in Python.

## lakers-python-v0.6.1

### Added

* Now producing wheels for Python 3.14, PyPy 3.11.

### Changed

* EAD items have a custom `__repr__`.
* Fixed package metadata.
* Updated underlying pyo3 to 0.28.
* Refactoring in the underlying lakers crate.

### Removed

* No longer producing wheels for PyPy 3.10 (as it became unsupported in PyO3).
