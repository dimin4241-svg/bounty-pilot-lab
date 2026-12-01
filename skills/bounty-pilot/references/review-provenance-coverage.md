# Review provenance and completeness

This is a documentation and accountability contract for authorized defensive
reviews. It adds no target interaction, discovery engine, execution mechanism,
scope permission or finding-status transition.

## Release identity before review

Keep the exact authorized scope, repository revision, and evidence for the
deployed release separate. The latest Git branch, release tag, version string,
explorer label, marketing page, or successful HTTP response alone does not
establish which code is deployed.

Use already available operator-approved release records, build attestations
and the existing deployment-verification procedure as applicable. Record the
observation time and evidence reference. For each component distinguish:

- Matching revision supported by reviewed deployment evidence.
- Mismatching revision: explicitly label the reviewed source as different.
- Unknown: no sufficiently reliable revision or identity evidence available.

Only the existing deployment-verification procedure can set deployment_status.
Do not infer that a proxy's implementation matches from the proxy itself.
For Web/mobile/server components with no trustworthy source-to-build mapping,
report the mapping as unknown; a source review remains source-only.

Pin the revision used by every session. When resuming a review or preparing a
report, recheck the previously approved evidence and observation date. If the
revision changes, do not transfer review credit to another revision. Do not
perform unapproved live actions to resolve missing identity evidence.

## Frozen review denominator

The operator defines a complete inventory of files and components within the
authorized review boundary before comparing review progress. Record the inventory
basis, revision, and exact file identity. Keep scope exclusions separately
with their authorization reference. Unknown scope is not an exclusion.
Do not substitute a selected folder, a shortlist or a model's estimate for the
whole declared inventory.

Record an exact file-level review reference for each completed unit. A folder
name, a file listed in a prompt, or an automated tool's mere enumeration is
not review evidence. Record partial, blocked and unreviewed units separately.
A changed revision or file digest invalidates previously attributed credit.
Keep the existing function-level coverage and submission checks; file coverage
does not replace them or demonstrate semantic coverage.

Report the following independently:

- Number of included units and number with current documented review credit.
- Excluded units with a scope basis, and units of unknown scope.
- Inventory completeness and provenance gaps.
- Blocked, partial, missing and stale reviews.
- Actual limitations, budget used and existing technical review status.

A budget cap, time limit or exhausted context may legitimately stop a review.
The output must then say PARTIAL, with an explicit remaining denominator,
rather than "complete", "nothing to find", or "secure". Do not bypass scope,
budget or safety boundaries in an attempt to reach 100 percent.

100 percent means all units in the supplied, approved inventory have matching
documented review records. It never means all execution paths, behaviors,
possible defects, or the real deployment have been independently verified.

## Optional repository-only administrative check

The standalone `research_admin/review_coverage.py` compares two private,
manually supplied JSON documents. See its schema and examples in
`research_admin/README.md`. It does not inspect source, contact a target,
authenticate a release record, verify review references, or alter the installed
skill's finding status. The operator must independently establish the inventory,
scope, evidence, current time and deployment identity. Completion is
documentation completeness, not technical validity.
