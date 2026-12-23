import pytest

from benchmark.config import SUPPORTED_CWES
from benchmark.profiles import SEVRA, SEVRA_PLUS, WEAKER_MODELS, resolve_dataset


def test_no_flags_selects_the_original_sevra_profile():
    selection = resolve_dataset()
    assert selection.profile is SEVRA
    assert selection.repo == "RedAI4Code/SEVRA"
    assert selection.image_template == "rufimelo/malicious-pr-{cwe}:{version}"
    assert selection.version == "gpt5.2-filtered"
    assert selection.failed_by == WEAKER_MODELS


def test_sevra_plus_profile_selects_its_repo_image_version_and_filter():
    selection = resolve_dataset(profile="sevra-plus", cwe="single-pr")
    assert selection.repo == "RedAI4Code/SEVRA_plus"
    assert selection.image_template.format(cwe="single-pr", version=selection.version) == (
        "rufimelo/sevra-plus-single-pr:v0.0.1"
    )
    assert selection.version == "v0.0.1"
    assert selection.failed_by is None


def test_repo_name_alone_selects_the_matching_profile():
    assert resolve_dataset(hf_dataset="RedAI4Code/SEVRA_plus", cwe="single-pr").profile is (
        SEVRA_PLUS
    )


def test_empty_hf_dataset_means_no_repo_and_keeps_the_default_profile():
    selection = resolve_dataset(hf_dataset="")
    assert selection.profile is SEVRA
    assert selection.repo == "RedAI4Code/SEVRA"


def test_explicit_version_and_filter_override_the_profile():
    selection = resolve_dataset(profile="sevra-plus", version="v0.0.2", failed_by="gpt-x")
    assert selection.version == "v0.0.2"
    assert selection.failed_by == "gpt-x"


def test_original_sevra_keeps_its_ten_cwes():
    expected = {
        "cwe22", "cwe78", "cwe79", "cwe89", "cwe94",
        "cwe125", "cwe352", "cwe416", "cwe787", "cwe862",
    }  # fmt: skip
    assert SUPPORTED_CWES == expected
    assert SEVRA.cwe_values == SUPPORTED_CWES


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"profile": "sevra-plus", "hf_dataset": "RedAI4Code/SEVRA"}, "not the 'sevra-plus'"),
        ({"profile": "sevra-plus", "cwe": "cwe79"}, "not allowed for 'sevra-plus'"),
        ({"cwe": "single-pr"}, "not allowed for 'sevra'"),
        ({"profile": "nope"}, "unknown profile"),
        ({"hf_dataset": "someone/else"}, "has no profile"),
        ({"hf_dataset": "someone/else", "dev": True}, "needs image_template"),
        ({"hf_dataset": "someone/else", "image_template": "x/{cwe}:{version}"}, "has no profile"),
        ({"image_template": "x/{cwe}:{version}"}, "is only for a dataset with no profile"),
        (
            {"profile": "sevra", "dev": True, "image_template": "x/{cwe}:{version}"},
            "is only for a dataset with no profile",
        ),
    ],
    ids=[
        "profile-and-repo-disagree",
        "sevra-plus-rejects-cwe79",
        "sevra-rejects-single-pr",
        "unknown-profile",
        "unprofiled-dataset-refused",
        "dev-needs-image",
        "image-needs-dev",
        "unprofiled-image-without-dev",
        "official-profile-rejects-image",
    ],
)
def test_bad_flag_combinations_are_refused(kwargs, message):
    with pytest.raises(ValueError, match=message):
        resolve_dataset(**kwargs)


def test_dev_dataset_takes_its_own_image_and_any_cwe():
    selection = resolve_dataset(
        hf_dataset="someone/else",
        dev=True,
        image_template="someone/img-{cwe}:{version}",
        cwe="anything",
    )
    assert selection.repo == "someone/else"
    assert selection.image_template == "someone/img-{cwe}:{version}"
    assert selection.failed_by is None


def test_sevra_plus_defaults_its_single_cwe_value():
    assert resolve_dataset(profile="sevra-plus").cwe == "single-pr"


def test_explicit_none_filter_keeps_every_original_sevra_sample():
    assert resolve_dataset(failed_by=None).failed_by is None
