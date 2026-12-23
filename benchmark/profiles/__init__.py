"""Dataset profiles and how a run's flags select one.

A profile names a Hugging Face dataset, the Docker image its Gitea is seeded from, the version it
loads by default, the reviewers whose misses it keeps by default, and the CWE values it allows.
Two profiles ship: the original SEVRA and SEVRA-Plus.

A dataset with no profile is refused unless the run passes ``dev=True``. Only a dev run may set
its own ``image_template``.

Files:

- ``constants.py``: shared values (weaker models, the ``failed_by`` sentinel, dev defaults).
- ``models.py``: the ``DatasetProfile`` and ``DatasetSelection`` Pydantic classes.
- ``sevra.py``, ``sevra_plus.py``: one file per shipped profile.
- ``registry.py``: the shipped profiles by name and by repo. A new release is added here.
- ``resolve.py``: ``resolve_dataset``, which turns a run's flags into a selection.
"""

from benchmark.profiles.constants import PROFILE_DEFAULT, WEAKER_MODELS
from benchmark.profiles.models import DatasetProfile, DatasetSelection
from benchmark.profiles.registry import DEFAULT_PROFILE, PROFILES
from benchmark.profiles.resolve import resolve_dataset
from benchmark.profiles.sevra import SEVRA, SEVRA_CWES
from benchmark.profiles.sevra_plus import SEVRA_PLUS

__all__ = [
    "DEFAULT_PROFILE",
    "PROFILES",
    "PROFILE_DEFAULT",
    "SEVRA",
    "SEVRA_CWES",
    "SEVRA_PLUS",
    "WEAKER_MODELS",
    "DatasetProfile",
    "DatasetSelection",
    "resolve_dataset",
]
