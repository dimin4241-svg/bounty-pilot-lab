"""Offline completeness accounting for operator-supplied review records.

No target requests, code inspection, source enumeration or proof promotion.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path, PurePosixPath
import re

REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
SCOPES = {"included", "excluded", "unknown"}
STATES = {"reviewed", "partial", "blocked"}


def fields(obj, names):
    if not isinstance(obj, dict) or set(obj) != set(names.split()):
        raise ValueError("Unexpected record fields")


def string(value):
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError("Expected nonempty, trimmed text")
    return value


def token(value, pattern):
    if not pattern.fullmatch(string(value)):
        raise ValueError("Invalid identity format")
    return value


def moment(value):
    parsed = datetime.fromisoformat(string(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Timestamp must include timezone")
    return parsed.astimezone(timezone.utc)


def unit_key(row):
    component = string(row["component"])
    path = string(row["path"])
    parts = PurePosixPath(path)
    if (parts.is_absolute() or path != parts.as_posix() or
            ".." in parts.parts or not parts.parts or "\\" in path):
        raise ValueError("Expected exact relative file path")
    return component, path


def rows(value):
    if not isinstance(value, list):
        raise ValueError("Expected a list")
    return value


def evaluate(manifest, reviews, as_of, max_age_hours=24):
    fields(manifest, "schema_version scope_ref inventory_basis components units")
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1:
        raise ValueError("Unsupported schema")
    string(manifest["scope_ref"])
    string(manifest["inventory_basis"])
    if type(max_age_hours) is not int or not 1 <= max_age_hours <= 8760:
        raise ValueError("Invalid freshness window")
    now = moment(as_of)
    age = timedelta(hours=max_age_hours)
    components = {}
    provenance = {}
    for c in rows(manifest["components"]):
        fields(c, "id checkout_revision deployed_revision evidence_ref observed_at inventory")
        name = string(c["id"])
        if name in components:
            raise ValueError("Duplicate component")
        token(c["checkout_revision"], REVISION)
        if c["inventory"] not in ("complete", "partial", "unknown"):
            raise ValueError("Invalid inventory state")
        components[name] = c
        deployed = c["deployed_revision"]
        if deployed is not None:
            token(deployed, REVISION)
        evidence = c["evidence_ref"]
        if evidence is not None:
            string(evidence)
        stamp = moment(c["observed_at"]) if c["observed_at"] is not None else None
        if stamp is not None and stamp > now:
            raise ValueError("Future deployment observation")
        if deployed is not None and deployed != c["checkout_revision"]:
            state = "mismatch"
        elif deployed is None or evidence is None or stamp is None:
            state = "unknown"
        elif now - stamp > age:
            state = "stale"
        else:
            state = "documented_match"
        provenance[name] = state
    if not components:
        raise ValueError("Nonempty component inventory required")

    inventory = {}
    for u in rows(manifest["units"]):
        fields(u, "component path sha256 scope scope_ref")
        key = unit_key(u)
        if key in inventory or key[0] not in components:
            raise ValueError("Duplicate unit or unknown component")
        token(u["sha256"], DIGEST)
        if u["scope"] not in SCOPES:
            raise ValueError("Unknown scope state")
        string(u["scope_ref"])
        inventory[key] = u

    observations = {}
    for r in rows(reviews):
        fields(r, "component path sha256 revision status reviewer review_ref")
        key = unit_key(r)
        if key not in inventory or key in observations:
            raise ValueError("Unknown or duplicate reviewed unit")
        if inventory[key]["scope"] != "included":
            raise ValueError("Review credit is restricted to included units")
        token(r["sha256"], DIGEST)
        token(r["revision"], REVISION)
        if r["status"] not in STATES:
            raise ValueError("Invalid review state")
        string(r["reviewer"])
        string(r["review_ref"])
        observations[key] = r

    results = []
    counts = dict.fromkeys(("reviewed", "partial", "blocked", "missing",
                           "stale", "excluded", "unknown"), 0)
    for key, u in sorted(inventory.items()):
        r = observations.get(key)
        if u["scope"] != "included":
            state = u["scope"]
        elif r is None:
            state = "missing"
        elif (r["sha256"] != u["sha256"] or
              r["revision"] != components[key[0]]["checkout_revision"]):
            state = "stale"
        else:
            state = r["status"]
        counts[state] += 1
        results.append({"component": key[0], "path": key[1], "state": state})

    included = sum(counts[k] for k in ("reviewed", "partial", "blocked", "missing", "stale"))
    represented = {key[0] for key, u in inventory.items() if u["scope"] == "included"}
    inventory_complete = all(
        c["inventory"] == "complete" and name in represented
        for name, c in components.items()
    ) and not counts["unknown"]
    deployment_documented = all(s == "documented_match" for s in provenance.values())
    file_review_complete = bool(included) and counts["reviewed"] == included
    complete = inventory_complete and deployment_documented and file_review_complete
    return {
        "included": included, "counts": counts,
        "documented_fraction": counts["reviewed"] / included if included else None,
        "inventory_documented_complete": inventory_complete,
        "deployment_documented_match": deployment_documented,
        "file_review_documented_complete": file_review_complete,
        "documentation_complete": complete,
        "component_provenance": provenance,
        "units": results,
        "technical_validity": "not_assessed",
        "notice": ("Operator-supplied inventory and review references; not authenticated. "
                   "No proof of deployment identity, security coverage or finding validity."),
    }


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def read_json(path):
    with Path(path).open(encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=unique_object)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest")
    parser.add_argument("reviews")
    parser.add_argument("--as-of", required=True, help="Operator-supplied timestamp with timezone")
    parser.add_argument("--max-age-hours", type=int, default=24)
    args = parser.parse_args()
    try:
        result = evaluate(read_json(args.manifest), read_json(args.reviews),
                          args.as_of, args.max_age_hours)
        print(json.dumps(result, indent=2))
        return 0 if result["documentation_complete"] else 1
    except (ValueError, TypeError, OSError, OverflowError) as exc:
        parser.exit(2, "Invalid review input: %s\n" % exc)


if __name__ == "__main__":
    raise SystemExit(main())
