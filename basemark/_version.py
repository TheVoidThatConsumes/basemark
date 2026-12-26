"""Single source of truth for the basemark version.

Mirrors pyproject.toml [project] version. Both must move together; the
packaging test (tests/test_packaging.py) pins them.
"""

__version__ = "0.1.0"
