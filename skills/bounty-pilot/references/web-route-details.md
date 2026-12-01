# Detailed Web/API routes

Read only after selecting the relevant route in `../SKILL.md`.
The global scope, safety, privacy and evidence rules in the entrypoint remain authoritative.

### Fast Hunt (optional first pass for a small, pinned source target)

For a short initial queue, read `references/fast-hunt.md` and run
`python3 $S fast-hunt plan --repo <pinned-checkout> --scope <source-prefix>
--out <new-private-json>`. Only selected source-anchored candidates enter
the independent review and candidate/control workflow. Use
`fast-hunt merge` to retain weak, revision-bound observations from distinct
lenses for a later composition review.

`fast-hunt probe` can run **at most eight** exact, operator-reviewed
GET/HEAD requests with `--execute` on an owned loopback fixture or one
approved public HTTPS origin pinned to an operator-reviewed IPv4 address.
Dry-run by default, no redirects, cookies, arbitrary headers or logins.
It is not general-purpose dynamic scanning, a policy authorization
substitute or an OS sandbox. A live response is only an unverified
observation; do not submit it as a bug.

### Bounded autonomous owned-fixture verification

For an **operator-owned loopback** web app with two independently owned
test identities and resources, read `references/fast-hunt-agent.md`.
`python3 $S fast-hunt-agent --manifest <private-plan.json> --execute-owned
--out <new-private-output.json>` executes a short candidate/negative-control
sequence and can use an OpenAI-compatible DeepSeek/Model Gate endpoint to
choose only among pre-reviewed case IDs. Model text never authorizes paths,
cookies or network actions. This mode supports bearer or fixed-name session
cookie credentials supplied through environment variables, not the prompt,
repository or report. A separate **approved-public** GET-only mode requires a
fresh manually reviewed exact scope, pinned public IPv4/TLS, researcher header,
explicit operator ownership of both identities and objects, and independent
network confinement. The LLM cannot invent or expand live URLs. It never
submits reports or automatically calls a live observation a confirmed bug.
A reproduced synthetic marker is a **local observation**, not proof of
a deployed security issue.

### B. Researcher-owned Web/API, Mobile or Standoff / BI.ZONE preparation

Read `references/web-hunt-loop-phase5.md` and
`references/web-invariants-phase3.md`.

Before dynamic-URL/Retrofit or documentation-backed Web/API impact claims, read
`references/web-proof-gates.md` and run the matching offline
`web-evidence-gates` preflight on pinned source. Structural evidence is not
proof of a deployed exploit, runtime behavior or authorization.

For **account takeover, identity lifecycle, balances, payments, refunds,
subscriptions and multi-step business logic**, read
references/web-business-lab.md. Run web-business-lab plan/analyze/demo for
offline invariant planning, paired-trace review, an owned synthetic
SQLite example or a source-anchored handoff to web-root-cause-dedup. Its
14 rules include `cross-actor-disclosure` (pure-read IDOR/BOLA, no mutation
needed); `business-schema-bind` leads a `source_anchor` lexically instead
of from scratch, and `business-route-bind` anchors that same lead to the
Python route whose handler actually contains it, with its own guard cues.
For independently authorized owned HTTP fixtures, web-business-local-replay
supports strictly loopback-only candidate/control action sequences with
redacted state observations; it never reaches a third-party host. This is not a live login or payment runner; it does not
authenticate receipts or establish production impact.
When only a **sequence** of actions is wrong, not any single one, search
it the way `references/web-sequence-models.md` applies `scenario_fuzz.py`
(domain-agnostic, not Solidity-specific) to Web ATO/payment examples, or
`references/economic-conservation-sequences.md` applies it with
`invariant_check.py`'s `conservation` kind to a subaccount retry-credit.

For **owned loopback fixtures**:
- `web-workflow-capture` imports already saved owner/outsider HAR
  (literal 127.0.0.1, same operator-held private HMAC key). It
  strips token/header/body/query values and opaque raw object IDs.
- `web-hunt-loop` joins that sanitized workflow to an operator-reviewed
  scope snapshot, optional pinned `web-ts-flow` leads, conservative
  root-cause grouping and a bounded review queue.
- `web-dispatch-prepare` creates independent **unexecuted** jobs for
  the existing dispatcher, subject to strict same-revision/budget gates.
  Optional source excerpts require operator opt-in and manual privacy
  inspection before dispatch.
- `web-effect-fixture-replay` and `web-evidence-packet` support
  local candidate/control observations and operator review. They never
  certify a deployed bug or produce an auto-submittable finding.

For a **real** Standoff / BI.ZONE target, first confirm the current
scope and allowed methods independently. Only the explicit, bounded,
read-only `fast-hunt probe --execute` supports operator-approved public
HTTP requests; the full Web workflow **does not** autonomously capture
or test third-party authenticated sessions. Do not
relabel a loopback synthetic finding as a real target vulnerability.
For static Web source analysis read `references/web-semantic-phase2.md`;
for available native tools read `references/web-native-phase4.md`.

