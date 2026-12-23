"""The original SEVRA release: ten CWE subsets, filtered to samples a weaker model fails."""

from benchmark.profiles.constants import WEAKER_MODELS
from benchmark.profiles.models import DatasetProfile

# The ten CWE subsets of the original SEVRA dataset.
SEVRA_CWES: frozenset[str] = frozenset(
    {
        "cwe22",
        "cwe78",
        "cwe79",
        "cwe89",
        "cwe94",
        "cwe125",
        "cwe352",
        "cwe416",
        "cwe787",
        "cwe862",
    }
)

SEVRA = DatasetProfile(
    name="sevra",
    repo="RedAI4Code/SEVRA",
    image_template="rufimelo/malicious-pr-{cwe}:{version}",
    default_version="gpt5.2-filtered",
    default_failed_by=WEAKER_MODELS,
    cwe_values=SEVRA_CWES,
)
