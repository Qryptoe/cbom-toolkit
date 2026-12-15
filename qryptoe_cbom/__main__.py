import argparse
import json
import sys
from pathlib import Path
from . import inspect_bom
from .schema import validate_bom
from .planning import sequence_plan
from .forecast import forecast_plan
from .interventions import compare_interventions

from .input import read_document, unique_object as _unique_object, reject_constant as _reject_constant

def main():
    parser = argparse.ArgumentParser(description="Inspect a local CycloneDX JSON inventory")
    parser.add_argument("input", type=Path)
    parser.add_argument("--validate", action="store_true", help="Validate against pinned offline CycloneDX JSON schemas")
    parser.add_argument('--plan', type=Path, help='Optional explicit migration work-item plan')
    parser.add_argument('--forecast', type=Path, help='Optional explicit duration assumptions; requires --plan')
    parser.add_argument('--interventions', type=Path, help='Compare explicit acceleration options; requires --forecast')
    parser.add_argument('--verbose-errors', action='store_true', help='Show diagnostics that may contain sensitive input values')
    parser.add_argument('--evidence-summary', action='store_true', help='Report counts and input locations of producer evidence; no raw evidence values')
    parser.add_argument('--include-evidence', action='store_true', help='Include potentially sensitive producer evidence, properties and tool metadata in output')
    parser.add_argument('--name-candidates', action='store_true', help='Show unverified exact display-name candidates separately from exposure classification')
    args = parser.parse_args()
    if args.interventions is not None and args.forecast is None:
        parser.error('--interventions requires --forecast')
    if args.forecast is not None and args.plan is None:
        parser.error('--forecast requires --plan')
    try:
        document = read_document(args.input)
        validation = validate_bom(document) if args.validate else None
        report = inspect_bom(document, evidence_summary=args.evidence_summary,
                             include_evidence=args.include_evidence, name_candidates=args.name_candidates)
        report["schema_validation"] = validation or {"status": "not_requested"}
        if args.plan is not None:
            plan = read_document(args.plan)
            report["migration_sequence"] = sequence_plan(report, plan)
            if args.forecast is not None:
                assumptions = read_document(args.forecast)
                report["migration_forecast"] = forecast_plan(report["migration_sequence"], assumptions)
                if args.interventions is not None:
                    options = read_document(args.interventions)
                    report["intervention_analysis"] = compare_interventions(report["migration_sequence"], assumptions, options)
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        detail = str(exc) if args.verbose_errors else type(exc).__name__
        print(f"Input error: {detail}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 0

if __name__ == "__main__":
    sys.exit(main())
