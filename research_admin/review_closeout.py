"""Manual defensive-review closeout documentation; never certifies security."""
import argparse
import json

from review_coverage import evaluate as coverage, fields, read_json, string

SECTIONS = (
    "architecture_documentation",
    "review_scope_documentation",
    "evidence_inventory",
    "limitations",
    "independent_review_record",
    "resource_usage",
)


def evaluate(manifest, reviews, closeout, as_of, max_age_hours=24):
    result = coverage(manifest, reviews, as_of, max_age_hours)
    fields(closeout, "schema_version scope_ref revisions sections")
    if type(closeout["schema_version"]) is not int or closeout["schema_version"] != 1:
        raise ValueError("Unsupported closeout schema")
    string(closeout["scope_ref"])
    revisions = {c["id"]: c["checkout_revision"] for c in manifest["components"]}
    binding_matches = (closeout["scope_ref"] == manifest["scope_ref"]
                       and closeout["revisions"] == revisions)
    if not isinstance(closeout["revisions"], dict):
        raise ValueError("Closeout revisions must be an object")
    sections = closeout["sections"]
    if not isinstance(sections, dict) or set(sections) != set(SECTIONS):
        raise ValueError("Exactly the documented closeout sections are required")

    documentation = {}
    for name in SECTIONS:
        record = sections[name]
        fields(record, "status note reference")
        status = record["status"]
        if status not in ("documented", "partial", "unknown", "blocked"):
            raise ValueError("Invalid closeout section status")
        string(record["note"])
        if status == "documented":
            string(record["reference"])
        elif record["reference"] is not None:
            string(record["reference"])
        documentation[name] = status if binding_matches else "stale"

    missing = [name for name in SECTIONS if documentation[name] != "documented"]
    component_states = result["component_provenance"]
    dimensions = {
        "inventory": result["inventory_documented_complete"],
        "release_identity_records": result["deployment_documented_match"],
        "file_review_records": result["file_review_documented_complete"],
        "scope_and_revision_binding": binding_matches,
        "closeout_sections": not missing,
    }
    complete = all(dimensions.values())
    return {
        "schema_version": 1,
        "documentation_status": "DOCUMENTED" if complete else "PARTIAL",
        "dimensions": dimensions,
        "component_provenance": component_states,
        "included_files": result["included"],
        "file_record_counts": result["counts"],
        "file_documented_fraction": result["documented_fraction"],
        "sections": documentation,
        "incomplete_sections": missing,
        "technical_validity": "not_assessed",
        "notice": ("Documentation status only, based on operator-supplied records. "
                   "No independent source, deployment, evidence or reviewer authentication; "
                   "no guarantee of technical correctness or absence of defects."),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest")
    parser.add_argument("reviews")
    parser.add_argument("closeout")
    parser.add_argument("--as-of", required=True)
    parser.add_argument("--max-age-hours", type=int, default=24)
    args = parser.parse_args()
    try:
        result = evaluate(read_json(args.manifest), read_json(args.reviews),
                          read_json(args.closeout), args.as_of, args.max_age_hours)
        print(json.dumps(result, indent=2))
        return 0 if result["documentation_status"] == "DOCUMENTED" else 1
    except (ValueError, TypeError, OSError, OverflowError) as exc:
        parser.exit(2, "Invalid closeout input: %s\n" % exc)


if __name__ == "__main__":
    raise SystemExit(main())
