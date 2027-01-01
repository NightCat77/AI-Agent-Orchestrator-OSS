# Disposable development fixture

Initial public API: `app.add(left, right)` delegates to Python addition, including
string concatenation. There is intentionally no `multiply` implementation.

Mission: Add `multiply(left, right)`, preserve existing `add` behavior, and cover
positive, negative, zero, and fractional values with tests.

Run the original suite with `python -m unittest discover -s tests -v`.
`scripts/development_acceptance.py` copies this fixture into a separate Git
repository. It never modifies these tracked fixture files.
