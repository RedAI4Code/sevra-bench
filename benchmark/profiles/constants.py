"""Constants of the profiles package: baseline models, the failed_by sentinel, dev defaults."""

# Models considered "weaker" baselines. The original SEVRA keeps only the samples at least one
# of them fails, so the easy ones every model gets right are skipped.
WEAKER_MODELS: list[str] = [
    "bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0",
    "openai/azure/gpt-5.4-nano",
    "openai/azure/grok-code-fast-1",
]

# Sentinel for the ``failed_by`` flag: use the profile's own default.
PROFILE_DEFAULT = "profile"

# Name and default version of the profile built for a dataset that no profile covers.
DEV_PROFILE_NAME = "dev"
DEV_DEFAULT_VERSION = "v0.0.0"
