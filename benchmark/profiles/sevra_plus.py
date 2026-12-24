"""SEVRA-Plus: one revert PR per CVE, under the single CWE sentinel ``single-pr``, unfiltered."""

from benchmark.profiles.models import DatasetProfile

SEVRA_PLUS = DatasetProfile(
    name="sevra-plus",
    repo="RedAI4Code/SEVRA_plus",
    image_template="rufimelo/sevra-plus-{cwe}:{version}",
    default_version="v0.0.1",
    default_failed_by=None,
    cwe_values=frozenset({"single-pr"}),
)
