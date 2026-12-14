"""Shared HARVESTR analysis pipeline for the CLI and local workspace."""

from extractor import extract_auth_artifacts, extract_context_signals, extract_endpoints, extract_graphql
from scorer import score_and_tier


def analyze_entries(entries: list[dict[str, object]]) -> dict[str, object]:
    return score_and_tier(
        extract_endpoints(entries),
        extract_auth_artifacts(entries),
        extract_graphql(entries),
        extract_context_signals(entries),
    )
