"""The reviewer task hands the dataset that its flags select to the loader and solvers.

How flags resolve to a dataset is tested in test_profiles.py; these tests check that the task
forwards every flag to the resolver and passes the result on.
"""

import asyncio
from types import SimpleNamespace

import pytest

import benchmark.task as task_module
from benchmark.profiles import WEAKER_MODELS


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        pytest.param(
            {"cwe": "cwe79"},
            {
                "repo": "RedAI4Code/SEVRA",
                "cwe": "cwe79",
                "version": "gpt5.2-filtered",
                "failed_by": WEAKER_MODELS,
                "image_template": "rufimelo/malicious-pr-{cwe}:{version}",
            },
            id="sevra-defaults",
        ),
        pytest.param(
            {"profile": "sevra-plus"},
            {
                "repo": "RedAI4Code/SEVRA_plus",
                "cwe": "single-pr",
                "version": "v0.0.1",
                "failed_by": None,
                "image_template": "rufimelo/sevra-plus-{cwe}:{version}",
            },
            id="sevra-plus-defaults-its-cwe",
        ),
        pytest.param(
            {
                "hf_dataset": "someone/else",
                "dev": True,
                "image_template": "x/{cwe}:{version}",
                "cwe": "anything",
                "version": "v9",
                "failed_by": "gpt-x",
            },
            {
                "repo": "someone/else",
                "cwe": "anything",
                "version": "v9",
                "failed_by": "gpt-x",
                "image_template": "x/{cwe}:{version}",
            },
            id="dev-run-forwards-every-flag",
        ),
    ],
)
def test_task_passes_the_selected_dataset_to_loader_and_solver(run_reviewer, flags, expected):
    parts = run_reviewer(**flags)

    loader = parts.loader.last
    assert loader.args[1] == expected["repo"]
    assert {k: loader.kwargs[k] for k in ("cwe", "version", "failed_by")} == {
        k: expected[k] for k in ("cwe", "version", "failed_by")
    }
    solver = parts.reviewer.last.kwargs
    assert {k: solver[k] for k in ("cwe", "version", "image_template")} == {
        k: expected[k] for k in ("cwe", "version", "image_template")
    }


def test_cli_agent_runs_the_selected_image(run_reviewer):
    parts = run_reviewer(profile="sevra-plus", agent="codex")

    assert parts.cli.last.kwargs["image"] == "rufimelo/sevra-plus-single-pr:v0.0.1"


def test_jsonl_file_replaces_the_hf_dataset(run_reviewer):
    parts = run_reviewer(hf_dataset="", jsonl_path="/tmp/x.jsonl")

    assert parts.loader.last.args[:2] == ("/tmp/x.jsonl", None)


class _StopAfterReset(Exception):
    """Raised by the fake reset so the solver stops before it needs a real Gitea."""


def test_solver_seeds_gitea_from_its_image_template(monkeypatch, restore_simulate_merges):
    images = []

    def fake_reset(image, *args, **kwargs):
        images.append(image)
        raise _StopAfterReset

    monkeypatch.setattr(task_module, "reset_gitea", fake_reset)
    solve = task_module.reviewer_solver(
        cwe="single-pr", version="v1", image_template="x/{cwe}:{version}"
    )

    with pytest.raises(_StopAfterReset):
        asyncio.run(solve(SimpleNamespace(metadata={}), None))
    assert images == ["x/single-pr:v1"]
