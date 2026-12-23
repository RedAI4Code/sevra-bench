"""The Pydantic classes for a profile and for one run's resolved selection."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from benchmark.profiles.constants import DEV_DEFAULT_VERSION, DEV_PROFILE_NAME


class DatasetProfile(BaseModel):
    """One release of the benchmark and its defaults."""

    model_config = ConfigDict(frozen=True)

    name: str
    repo: str
    image_template: str
    default_version: str
    # None keeps every sample; a list keeps those that one of the named models fails.
    default_failed_by: list[str] | None
    # None means any value is accepted (used for dev datasets).
    cwe_values: frozenset[str] | None

    @classmethod
    def for_dev(cls, repo: str, image_template: str) -> DatasetProfile:
        """Build the profile for a dataset that no shipped profile covers.

        Parameters
        ----------
        repo : str
            The Hugging Face repo to load.
        image_template : str
            The Docker image template, with ``{cwe}`` and ``{version}`` placeholders.

        Returns
        -------
        DatasetProfile
            A profile that accepts any CWE and keeps every sample.
        """
        return cls(
            name=DEV_PROFILE_NAME,
            repo=repo,
            image_template=image_template,
            default_version=DEV_DEFAULT_VERSION,
            default_failed_by=None,
            cwe_values=None,
        )

    @property
    def is_dev(self) -> bool:
        """True for a profile built by ``for_dev``, not shipped with the benchmark."""
        return self.name == DEV_PROFILE_NAME

    def resolve_cwe(self, cwe: str | None) -> str | None:
        """Return the CWE a run uses under this profile.

        Parameters
        ----------
        cwe : str | None
            The CWE the run asked for, or None.

        Returns
        -------
        str | None
            ``cwe`` itself; for a profile with exactly one allowed value and no ``cwe``, that
            value; otherwise None.

        Raises
        ------
        ValueError
            If ``cwe`` is not one the profile allows.
        """
        if self.cwe_values is None:
            return cwe
        if cwe is None:
            # A profile with one value (SEVRA-Plus's "single-pr") always means that value.
            return next(iter(self.cwe_values)) if len(self.cwe_values) == 1 else None
        if cwe not in self.cwe_values:
            allowed = ", ".join(sorted(self.cwe_values))
            raise ValueError(f"cwe {cwe!r} is not allowed for {self.name!r} (allowed: {allowed})")
        return cwe


class DatasetSelection(BaseModel):
    """The dataset, image, version and filter one run uses, after the flags are resolved."""

    model_config = ConfigDict(frozen=True)

    profile: DatasetProfile
    repo: str
    cwe: str | None
    version: str
    failed_by: str | list[str] | None
    image_template: str
