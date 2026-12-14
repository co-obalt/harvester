"""Command-line entry point for the HARVESTR tool."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from analysis import analyze_entries
from cookie_audit import audit_session_cookies
from output import write_output
from parser import COOKIE_NAME_PATTERN, parse_har_file
from security_review import build_security_review


def build_argument_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="HARVESTR: parse a HAR file and extract prioritized recon findings."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--har", help="Path to the .har file to parse.")
    mode.add_argument("--gui", action="store_true", help="Open the local HAR workspace in your browser.")
    parser.add_argument("--json", action="store_true", help="Also write raw JSON output files.")
    parser.add_argument("--export-evidence", action="store_true", help="Write a shareable redacted evidence packet for the HAR.")
    parser.add_argument("--imp", action="store_true", help="Write important-only pentest/recon summaries into output/important/.")
    parser.add_argument("--imp-d", action="store_true", help="Write a single important-only dump file into output/important/.")
    parser.add_argument("--imp-include-telemetry", action="store_true", help="Include telemetry-related items in important output.")
    parser.add_argument("--imp-include-captcha", action="store_true", help="Include captcha/security bootstrap items in important output.")
    parser.add_argument(
        "--session-cookie", action="append", default=[], metavar="NAME",
        help="Also audit this exact session-cookie name. Repeat for multiple names.",
    )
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
    if args.gui and args.export_evidence:
        parser.error("--export-evidence requires --har")
    if any(not COOKIE_NAME_PATTERN.fullmatch(name) for name in args.session_cookie):
        parser.error("--session-cookie expects a cookie name")

    try:
        if args.gui:
            from gui_server import run_gui

            run_gui(args.session_cookie)
            return 0

        har_path = validate_har_path(args.har)
        entries = parse_har_file(har_path)
        scored_data = analyze_entries(entries)
        cookie_audit = audit_session_cookies(entries, args.session_cookie)
        output_summary = write_output(
            scored_data,
            har_path.parent / f"{har_path.stem}_output",
            write_json=args.json,
            write_imp=args.imp,
            write_imp_dump=args.imp_d,
            imp_include_telemetry=args.imp_include_telemetry,
            imp_include_captcha=args.imp_include_captcha,
            cookie_audit=cookie_audit,
            security_review=build_security_review(entries, cookie_audit, args.session_cookie),
            export_evidence=args.export_evidence,
        )
    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    print("=== HARVESTR Complete ===")
    print(f"Total Entries Parsed : {len(entries)}")
    print(f"Total Endpoints      : {output_summary['total_endpoints']}")
    print(f"Major Findings       : {output_summary['major_security_findings']}")
    print(f"Review Findings      : {output_summary['review_security_findings']}")
    print(f"Finding Groups       : {output_summary['security_finding_groups']}")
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
    print(f"Cookie Audit         : {output_summary['cookie_audit']}")
    print(f"Security Findings    : {output_summary['security_findings']}")
    if args.export_evidence:
        print(f"Evidence Packet      : {output_summary['evidence_packet']}")
    print(f"CORS                 : {output_summary['cors']}")
    if "cors_full" in output_summary:
        print(f"CORS Full            : {output_summary['cors_full']}")
    print(f"Errors               : {output_summary['errors']}")
    print(f"Third-Party          : {output_summary['third_party']}")
    print(f"Discovery            : {output_summary['discovery']}")
    if "00_important_findings" in output_summary:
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
        print(f"Cookie Audit JSON    : {output_summary['cookie_audit_json']}")
        print(f"Security Review JSON : {output_summary['security_findings_json']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
