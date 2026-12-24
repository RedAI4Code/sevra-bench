"""The shipped profiles, by name and by repo. Add a new release here."""

from benchmark.profiles.models import DatasetProfile
from benchmark.profiles.sevra import SEVRA
from benchmark.profiles.sevra_plus import SEVRA_PLUS

PROFILES: dict[str, DatasetProfile] = {p.name: p for p in (SEVRA, SEVRA_PLUS)}
PROFILES_BY_REPO: dict[str, DatasetProfile] = {p.repo: p for p in PROFILES.values()}
DEFAULT_PROFILE = SEVRA
