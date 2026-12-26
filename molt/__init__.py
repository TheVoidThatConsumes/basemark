"""molt — configuration drift detection for the Gossamer suite.

Molt canonicalizes security-sensitive configuration (IAM JSON policies,
Dockerfiles, Kubernetes manifests, nginx configuration) into a deterministic
form before hashing, so formatting-only changes never register as drift and
every semantic change does. See README.md for the philosophy and DECISIONS.md
for the design record.
"""

from molt._version import __version__

__all__ = ["__version__"]
