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
    parser.add_argument("--json", action="store_true", help="Also write raw JSON output files.")
    parser.add_argument("--imp", action="store_true", help="Write important-only pentest/recon summaries into output/important/.")
    parser.add_argument("--imp-d", action="store_true", help="Write a single important-only dump file into output/important/.")
    parser.add_argument("--imp-include-telemetry", action="store_true", help="Include telemetry-related items in important output.")
    parser.add_argument("--imp-include-captcha", action="store_true", help="Include captcha/security bootstrap items in important output.")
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
        output_summary = write_output(
            scored_data,
            har_path.parent / f"{har_path.stem}_output",
            write_json=args.json,
            write_imp=args.imp,
            write_imp_dump=args.imp_d,
            imp_include_telemetry=args.imp_include_telemetry,
            imp_include_captcha=args.imp_include_captcha,
        )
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
    print(f"Subdomains           : {output_summary['subdomains']}")
    print(f"Endpoints            : {output_summary['endpoints']}")
    print(f"Tokens               : {output_summary['tokens']}")
    print(f"Cookies              : {output_summary['cookies']}")
    print(f"CORS                 : {output_summary['cors']}")
    if "cors_full" in output_summary:
        print(f"CORS Full            : {output_summary['cors_full']}")
    print(f"Errors               : {output_summary['errors']}")
    print(f"Third-Party          : {output_summary['third_party']}")
    print(f"Discovery            : {output_summary['discovery']}")
    if args.imp:
        print("Important Summaries  :")
        for key in (
            "00_important_findings",
            "01_high_value_tokens",
            "02_emails_and_accounts",
            "03_high_value_endpoints",
            "04_auth_and_session_clues",
            "05_high_value_response_data",
            "06_follow_up_pointers",
        ):
            print(f"  {key:<22} {output_summary[key]}")
    if args.imp_d:
        print(f"Important Dump       : {output_summary['important_dump']}")
    if args.json:
        print(f"Core Attack Surface  : {output_summary['core_attack_surface']}")
        print(f"Context Signals      : {output_summary['context_signals']}")
        print(f"Evidence Index       : {output_summary['evidence_index']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
