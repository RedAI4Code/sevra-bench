"""Turn a run's dataset flags into one ``DatasetSelection``."""

from __future__ import annotations

from benchmark.profiles.constants import PROFILE_DEFAULT
from benchmark.profiles.models import DatasetProfile, DatasetSelection
from benchmark.profiles.registry import DEFAULT_PROFILE, PROFILES, PROFILES_BY_REPO


def resolve_dataset(
    profile: str | None = None,
    hf_dataset: str | None = None,
    cwe: str | None = None,
    dev: bool = False,
    image_template: str | None = None,
    version: str | None = None,
    failed_by: str | list[str] | None = PROFILE_DEFAULT,
) -> DatasetSelection:
    """Turn the dataset flags into one selection, or raise ``ValueError``.

    Parameters
    ----------
    profile : str | None
        Name of a shipped profile (``sevra`` or ``sevra-plus``).
    hf_dataset : str | None
        Hugging Face repo. A repo a profile uses selects that profile; any other repo is a dev
        run. Empty means "none": the caller loads a local JSONL file instead.
    cwe : str | None
        CWE subset. Must be one the profile allows; a single-value profile fills it in.
    dev : bool
        Allow a repo that no profile uses.
    image_template : str | None
        Docker image template for a dev run. Refused for shipped profiles.
    version : str | None
        Dataset version. Defaults to the profile's.
    failed_by : str | list[str] | None
        Keep only samples these models fail. ``PROFILE_DEFAULT`` uses the profile's list;
        ``None`` keeps every sample.

    Returns
    -------
    DatasetSelection
        The resolved repo, CWE, version, ``failed_by`` filter and image template.

    Raises
    ------
    ValueError
        If the flags name an unknown profile, mix a profile with a different repo, pick a CWE
        the profile does not allow, or set a dev-only flag without ``dev=True``.
    """
    hf_dataset = hf_dataset or None
    chosen = _choose_profile(profile, hf_dataset, dev, image_template)
    return DatasetSelection(
        profile=chosen,
        repo=_check_repo(chosen, hf_dataset),
        cwe=chosen.resolve_cwe(cwe),
        version=version or chosen.default_version,
        failed_by=chosen.default_failed_by if failed_by == PROFILE_DEFAULT else failed_by,
        image_template=image_template or chosen.image_template,
    )


def _choose_profile(
    profile: str | None,
    hf_dataset: str | None,
    dev: bool,
    image_template: str | None,
) -> DatasetProfile:
    """The profile a run uses: named, matched by repo, the default, or a dev profile."""
    if profile is not None:
        chosen = _named_profile(profile)
    elif hf_dataset is None:
        chosen = DEFAULT_PROFILE
    elif hf_dataset in PROFILES_BY_REPO:
        chosen = PROFILES_BY_REPO[hf_dataset]
    else:
        return _dev_profile(hf_dataset, dev, image_template)

    if image_template is not None:
        raise ValueError(
            f"image_template is only for a dataset with no profile, but {chosen.name!r} has "
            "one: drop image_template, or give a repo that no profile uses and pass dev=True"
        )
    return chosen


def _named_profile(name: str) -> DatasetProfile:
    """The shipped profile called ``name``; an unknown name is refused."""
    if name not in PROFILES:
        raise ValueError(f"unknown profile {name!r} (known: {', '.join(PROFILES)})")
    return PROFILES[name]


def _dev_profile(hf_dataset: str, dev: bool, image_template: str | None) -> DatasetProfile:
    """The profile for a repo no shipped profile uses; needs ``dev`` and an image template."""
    if not dev:
        raise ValueError(
            f"hf_dataset {hf_dataset!r} has no profile; pass dev=True and an image_template"
        )
    if image_template is None:
        raise ValueError("a dev dataset needs image_template")
    return DatasetProfile.for_dev(hf_dataset, image_template)


def _check_repo(chosen: DatasetProfile, hf_dataset: str | None) -> str:
    """The repo a run loads; a shipped profile refuses any repo but its own."""
    repo = hf_dataset or chosen.repo
    if not chosen.is_dev and repo != chosen.repo:
        raise ValueError(
            f"hf_dataset {repo!r} is not the {chosen.name!r} profile's repo ({chosen.repo!r}); "
            "drop profile, or pass the profile's own repo"
        )
    return repo
