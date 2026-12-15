import argparse
import json
import sys
from pathlib import Path
from . import inspect_bom
from .schema import validate_bom
from .planning import sequence_plan
from .forecast import forecast_plan
from .interventions import compare_interventions

def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON member: {key}")
        result[key] = value
    return result

def _reject_constant(value):
    raise ValueError(f"Invalid JSON constant: {value}")

def main():
    parser = argparse.ArgumentParser(description="Inspect a local CycloneDX JSON inventory")
    parser.add_argument("input", type=Path)
    parser.add_argument("--validate", action="store_true", help="Validate against pinned offline CycloneDX JSON schemas")
    parser.add_argument('--plan', type=Path, help='Optional explicit migration work-item plan')
    parser.add_argument('--forecast', type=Path, help='Optional explicit duration assumptions; requires --plan')
    parser.add_argument('--interventions', type=Path, help='Compare explicit acceleration options; requires --forecast')
    args = parser.parse_args()
    if args.interventions is not None and args.forecast is None:
        parser.error('--interventions requires --forecast')
    if args.forecast is not None and args.plan is None:
        parser.error('--forecast requires --plan')
    try:
        document = json.loads(args.input.read_text(encoding="utf-8"),
                              object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        validation = validate_bom(document) if args.validate else None
        report = inspect_bom(document)
        report["schema_validation"] = validation or {"status": "not_requested"}
        if args.plan is not None:
            plan = json.loads(args.plan.read_text(encoding="utf-8"), object_pairs_hook=_unique_object,
                              parse_constant=_reject_constant)
            report["migration_sequence"] = sequence_plan(report, plan)
            if args.forecast is not None:
                assumptions = json.loads(args.forecast.read_text(encoding="utf-8"), object_pairs_hook=_unique_object,
                                         parse_constant=_reject_constant)
                report["migration_forecast"] = forecast_plan(report["migration_sequence"], assumptions)
                if args.interventions is not None:
                    options = json.loads(args.interventions.read_text(encoding="utf-8"), object_pairs_hook=_unique_object,
                                         parse_constant=_reject_constant)
                    report["intervention_analysis"] = compare_interventions(report["migration_sequence"], assumptions, options)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    return 0

if __name__ == "__main__":
    sys.exit(main())
