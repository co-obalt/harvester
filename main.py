"""Command-line entry point for the HARVESTR tool."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from extractor import (
    extract_auth_artifacts,
    extract_context_signals,
    extract_endpoints,
    extract_graphql,
)
from output import write_output
from parser import parse_har_file
from scorer import score_and_tier


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="HARVESTR: parse a HAR file and extract prioritized recon findings."
    )
    parser.add_argument("--har", required=True, help="Path to the .har file to parse.")
    return parser


def validate_har_path(file_path: str) -> Path:
    """Validate that the provided HAR path exists and has the correct extension."""
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File does not exist: {path}")

    if path.suffix.lower() != ".har":
        raise ValueError("Provided file must have a .har extension.")

    return path


def main() -> int:
    """Run the CLI tool."""
    parser = build_argument_parser()
    args = parser.parse_args()

    try:
        har_path = validate_har_path(args.har)
        entries = parse_har_file(har_path)
        auth_artifacts = extract_auth_artifacts(entries)
        endpoints = extract_endpoints(entries)
        graphql_ops = extract_graphql(entries)
        context_signals = extract_context_signals(entries)
        scored_data = score_and_tier(endpoints, auth_artifacts, graphql_ops, context_signals)
        output_summary = write_output(scored_data, har_path.parent / "output")
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print("=== HARVESTR Complete ===")
    print(f"Total Entries Parsed : {len(entries)}")
    print(f"Total Endpoints      : {output_summary['total_endpoints']}")
    print(f"Tier 1 (High)        : {output_summary['total_tier1']}")
    print(f"Tier 2 (Medium)      : {output_summary['total_tier2']}")
    print(f"Tier 3 (Low)         : {output_summary['total_tier3']}")
    print(f"Auth Artifacts       : {output_summary['total_auth_artifacts']}")
    print(f"GraphQL Operations   : {output_summary['total_graphql_ops']}")
    print(f"Redirects            : {output_summary['total_redirects']}")
    print(f"CORS Findings        : {output_summary['total_cors_findings']}")
    print(f"Error Findings       : {output_summary['total_errors']}")
    print(f"Third-Party Hosts    : {output_summary['total_third_party_hosts']}")
    print()
    print("Output files written:")
    print(f"Core Attack Surface  : {output_summary['core_attack_surface']}")
    print(f"Context Signals      : {output_summary['context_signals']}")
    print(f"Evidence Index       : {output_summary['evidence_index']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
