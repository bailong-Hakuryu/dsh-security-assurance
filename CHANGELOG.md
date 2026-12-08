# Changelog

## [Unreleased]

## [0.1.0-rc.18] - 2026-12-08

- **Harness 0.2.1 / 0.2.2 & Node 24 matrix:** Admit DeepSeek Harness
  `0.2.1-rc.1` through `0.2.1-rc.5` and `0.2.2-rc.1` through `0.2.2-rc.5`,
  declare `engines.dsh: ">=0.1.2-alpha.1 <0.3.0-0"`, raise `engines.node` to
  `^22.19.0 || >=24.9.0`, and route Harness `>=0.2.2-alpha.2` compatibility
  lanes exclusively to Node 24 while keeping Node 22/24 coverage for earlier
  Harness versions. Add `prepare` for git-source installs.
- **Standalone boot & cross-plugin decoupling:** Remove the deleted upstream
  `@deepseek-ai/dsh-invariants` peer dependency and patch entry, make
  `dsh-security-assurance/invariant` self-contained without hard-injecting
  `invariants` or `securityAssuranceHostRepositories`, and lazily bind
  `dsh-security-assurance/control-plane-provider` to optional
  `dsh-engineering-control-plane` (`^0.2.2 || ^0.3.0`). Both plugins now boot
  independently or jointly in any order.
- **Bundle & `.d.ts` packaging fixes:** Consolidate ESM entries into a single
  multi-entry `tsdown` build with shared `lib/chunks/*.js`, eliminate all
  `globalThis[Symbol.for(...)]` mutable registries and global symbol backdoors,
  and add `scripts/finalize-dts.mjs` plus CI verification so shipped
  `lib/types/**/*.d.ts` files have zero raw `.ts`/`.tsx` imports.
- **Security audit remediation:** Merge overlapping secret redaction spans and
  expand PEM/PGP/camelCase/multiline redaction rules; re-verify material and
  redaction digests before egress authorization and isolate `Promise.race`
  rejections; verify `slice.digest` in candidate admission and harden O(N)
  format-repair lexing with nesting depth cap; harden all 6 built-in/report
  analyzers (`npm-audit`, `gitleaks`, `github-actions`, `pnpm-lockfile`,
  `npm-publish-surface`, `node-package-lifecycle`) and safe `INELIGIBLE`
  finding projection; enforce `requireHarnessVerification` fail-closed gate,
  Schemastery `Config` schemas, CAS policy reconciliation, SQLite
  `busy_timeout`/`0o600` WAL/SHM/crash recovery, symlink-safe `O_NOFOLLOW`
  release CLIs, and 40-char SHA-pinned GitHub Actions across all workflows.
- Admit DeepSeek Harness `0.2.0-rc.2`, npm `latest` since 2026-09-29, into
  the closed verified set and the exact DSH peer disjunction. It ships the
  same Cordis graph as 0.2.0-rc.1 (`4.0.4`, loader `1.0.5`, include `1.0.9`),
  so the Cordis peers are unchanged. Before admission its daily matrix
  lanes failed only the four fail-closed version-admission checks in
  `tests/invariant.spec.ts`; the build, typecheck, and joint E2E passed.
  Release browser proofs now also run on 0.2.0-rc.2.
- Exercise a real Control Plane Design decision wait in the dual-plugin tests:
  no Developer or Security Assessment may run before fresh user answers and
  Design Closure, and workspace drift must block continuation before a new
  fenced lease and exact workspace-change assessment.
- The release browser proof now defaults to the npm `latest` Harness, read
  at run time, instead of a hard-coded `0.1.5-rc.3`. An explicit
  `DSH_BROWSER_HARNESS_VERSION` still wins, and either must be in the verified
  set, so a newly published npm `latest` fails closed until it is admitted.

- npm `latest` now points to `0.1.0-rc.17` (moved from `0.1.0-rc.12` on
  2026-09-29), alongside `next`. rc.12 admits no Harness beyond 0.1.5-rc.1,
  so it failed closed on Harness `latest` 0.1.7-rc.2, and its optional
  Control Plane peer `^0.1.0` rejects Control Plane `latest` 0.2.2, which
  binds Security rc.17 exactly. The registry package is byte-identical to the
  verified rc.17 candidate. This is still a release candidate, not 0.1.0.

## [0.1.0-rc.17] - 2026-09-28

- Admit DeepSeek Harness `0.2.0-rc.1`, npm `next` since 2026-09-28, into
  the closed verified set and the exact DSH peer disjunction. It ships the
  same Cordis graph as 0.1.7 (`4.0.4`, loader `1.0.5`, include `1.0.9`), so
  the Cordis peers are unchanged. Before admission its matrix lanes failed
  only the fail-closed version check; the full suite, joint E2E, packed
  profile smoke, and the release browser proof of the retained candidate now
  pass on it.

- Preserve strict Typert codec compatibility in the published artifact (ADR
  0329). Host and Remote contributions expose both `schema` and `create()`
  using the same generated parser, so a candidate built on the primary
  Harness also loads on 0.1.7. Per-version source rebuilds alone did not
  catch the missing factory; release acceptance now explicitly exercises
  one retained candidate on both 0.1.5-rc.3 and 0.1.7-rc.2.

- Qualify the optional Control Plane integration against exactly `0.2.2`.
  Publish this RC only to `next`, retaining `latest` at `0.1.0-rc.12`.

- Name the launch workspace on every Repository surface (ADR 0328). The
  Workbench repository list puts it first with a "当前启动目录 / Launch
  workspace" badge, and the `security_repositories` card puts it first and
  labels every entry with a short Repository ID, so several "Current
  workspace" entries from earlier launch directories can be told apart.
  Earlier entries stay enabled.

- Keep focus inside the open Workbench dialog when a Host control takes it.
  Harness 0.1.7's composer focuses itself shortly after the page loads; if
  that lands after the dialog opened, focus left the modal and Escape and the
  Tab trap stopped applying. Focus now returns to the dialog's last focused
  control, and closing the dialog still returns it to the launcher. The
  release browser proof now names what holds focus when a focus check fails.

- Admit DeepSeek Harness `0.1.7-alpha.2`, `0.1.7-rc.1`, and `0.1.7-rc.2`
  (ADR 0327). The closed verified set and the exact DSH peer disjunction add
  them, and the Cordis peers add the graph they ship (`4.0.4`, loader
  `1.0.5`, include `1.0.9`). `0.1.6-*` and `0.1.7-alpha.1` ship
  intermediate graphs and stay closed. `/security` now tags its instructions
  with its own `dsh-security-assurance` source kind, because 0.1.7 removed
  the shared `plugin` kind. The Workbench now draws its own icons: 0.1.7
  renamed the host icons it used, and the sidebar launcher crashed instead of
  rendering. Verified on 0.1.7-rc.2: full suite, joint E2E, the packed
  dual-plugin profile smoke, and the release-mode browser Workbench proof.

## [0.1.0-rc.16] - 2026-09-27

- Qualify the optional Control Plane integration against exactly `0.2.1`,
  which lets a reworked Mission be approved again. Publish this RC only to
  `next`, retaining `latest` at `0.1.0-rc.12`.

- Tell the model which Repository is the launch workspace (ADR 0326).
  `security_repositories` now adds `hostBindingIds` (e.g.
  `["current-workspace"]`) to the Repository a current Host binding resolved
  to, and `/security` tells the model to choose by it. A real run launched from
  a third directory listed three "Current workspace" entries; the model
  assessed the wrong one and reported it as the workspace. No paths are added.
- Tell the model where a Finding is (ADR 0325, amending ADR 0130).
  `security_assessment_findings` now adds a `location` — repository-relative
  path and JSON pointer, e.g. `package.json` `/scripts/postinstall` — when
  every segment passes a strict allowlist; anything else is omitted, and the
  anchor's digest and the file's content never reach the model. The findings
  card shows it as `path#pointer`.
- Point a model that passes a Control Plane assurance identity
  (`mission-…:assurance:…`) to a Security tool at the right identity: the
  rejection now says to use the `asm-` identity the Mission status lists in
  `externalAssessmentIds` (Control Plane ADR 0095). A real Mission run showed
  the model trying the Control Plane identity and giving up.

## [0.1.0-rc.15] - 2026-09-27

- Qualify the optional Control Plane integration against exactly `0.2.0`;
  the projection cache now uses its `./projection` export. Publish this RC
  only to `next`, retaining `latest` at `0.1.0-rc.12`.

- Make the release `WORKBENCH` proof pass for a candidate that ships the local
  Workbench (ADR 0324). The packed browser E2E now installs a fresh Harness
  (default the npm `latest`, `0.1.5-rc.3`) and operates the candidate's own
  Workbench through real controls, with no test-only package or bridge; it
  selects that flow from the packed bundle patch instead of a manifest marker
  no candidate declared. The retired reference-package scenario could no
  longer load on any supported Harness.
- Fix two Workbench defects the real-browser run exposed. Evidence links on
  an unsealed Assessment are now facts with a note instead of controls; before,
  opening one made the Service answer `CONFLICT` and ended the session. And
  focus now stays inside the dialog when a view change removes the focused
  control; before, Escape and the Tab trap stopped working after opening an
  Assessment from the list.
- Open an Assessment in the Workbench straight from its tool card
  (ADR 0323). Start, status, findings, resume, cancel, and export cards offer
  「在工作台中打开」 once the Workbench is available; the card passes only a
  canonical Assessment identity, and the Workbench opens it under a fresh
  local context. Cards still call no Service and hold no context. The
  Assessment detail now also leads back to the Assessment list, which it
  previously could not.
- Open the Security Assurance Workbench from the Harness Web sidebar
  (ADR 0321). The direct-use bundle now enables `workbench-local`, which
  issues expiring Workbench contexts only to a page Harness Web has already
  authenticated, with exactly the model tools' permissions; Risk Decisions,
  break-glass, Evidence disclosure, and export download stay grants only a
  deployment resolver can make. The `./client` bundle carries the Workbench
  beside the tool cards, requests only the page's platform modules, and
  bundles its strict Remote codecs (about 630 kB unminified). The profile
  smoke now proves over the real `/api` transport that an unauthenticated
  caller receives no context. A composition that enables `workbench-remote`
  must disable `workbench-local`.
- Run the Workbench client tests again, against the current API Gateway
  client. Because Harness no longer decodes Remote results in the browser,
  the Controller itself must now reject schema-invalid Evidence views.
- Renumber the tool-card ADR to 0322, because 0320 already names the npm
  publish-surface ADR.
- Render the eight Security tools as native Harness Web cards (ADR 0322): a
  one-line title and summary with state, verdict, and severity chips, which
  expands into details and the raw input and output. The browser-only
  `./client` bundle reproduces the Harness loader factory format, keeps React
  external, and holds no authority. The packed profile smoke now asserts the
  Web boot graph serves it, and the packed browser E2E no longer mistakes it
  for the retired Workbench client.
- Show `/security` text in Chinese and English, because Harness localizes only
  its built-in commands. Make `limit` optional on `security_repositories` and
  `security_assessment_findings` with a bounded default of 20, so a model that
  omits the page size no longer fails the call.
- Admit DeepSeek Harness `0.1.5-rc.3`, the current npm `latest`, into the
  closed verified compatibility set and exact DSH peer disjunction. Before
  this, a direct-use install on rc.3 failed the composition invariant closed
  and a fresh `npm install dsh-security-assurance` failed with `ERESOLVE`.
- Pin the Cordis vendor peers to the exact graph the verified Harness
  versions ship: `@deepseek-ai/cordis` `4.0.1 || 4.0.2`,
  `@deepseek-ai/cordis-plugin-loader` `1.0.2 || 1.0.3`, and the optional
  `@deepseek-ai/cordis-plugin-include` `1.0.6 || 1.0.7`. The previous
  floating ranges let npm select the 0.1.7-era Cordis 4.0.4 graph, whose
  optional loader and include peers conflict with rc.3's pinned Cordis.
- Read the packed manifest in the profile smoke and packed browser E2E
  scripts through a bare archive name, so `release:check` also passes from
  Git Bash on Windows, where GNU tar reads `C:\...` as a remote host.
- Bind every current v0.1 Analyzer qualification to the only implemented
  `security/standard` Assessment Profile. Catalog and Start Preflight now
  report `security/deep` or Host-defined Profiles as unsupported, and a direct
  Service start that omits preflight can seal only `INDETERMINATE` instead of
  reusing Standard PURE Evidence as a stronger Profile claim.
- Publish the fixed five-role Security Role Catalog as bounded `PROPOSAL_ONLY`
  capability summaries without prompts, factories, credentials, or decision
  authority. Every role remains explicitly unsupported until qualified
  subagent execution exists, and Deep Start Preflight now reports the separate
  `NO_ELIGIBLE_ROLE_COMPOSITION` blocker.
- Version and digest-bind every fixed Role Catalog entry, and include the exact
  bounded Catalog in Start Preflight so confirmation binds the role identities
  that were disclosed. Older v1 summaries remain parseable, partial lineage is
  rejected, and no executable Role Definition or Provider authority is implied.
- Add a public, authority-free `RoleContextGrantV1` contract kit that binds an
  exact Role Attempt to protected Subject Inventory, Source Slice and Evidence
  references, explicit disclosure categories, peer visibility and bounded byte
  and token grants. Creation is deterministic and immutable; parsing recomputes
  the digest and rejects tampering, budget overruns and ambiguous references.
- Add deterministic `SourceSliceRequestV1` creation and parsing plus a
  fail-closed static preflight. Requests bind the exact Context Grant, Subject,
  purpose, obligation, canonical target, raw source digest, egress selection and
  requested budget. Preflight aggregates every static mismatch and can only
  reject or require the full protected material review; it never grants source
  content, Provider access or a capability.
- Add package-private protected materialization for one exact Source Slice
  Request. It reparses and statically admits the exact Context Grant and Request,
  reverifies the complete content-addressed Subject, enforces the frozen Target,
  matches Request, Manifest and observed raw-byte digests, and meters actual
  bytes before returning deeply frozen local text. The result is not exported,
  egress-approved, redacted, or eligible for a new Context Grant.
- Add package-private high-confidence secret inspection for protected Source
  Slice material. Findings retain only type, UTF-16 location and keyed
  HMAC-SHA-256 fingerprint, while the raw match and key are never returned.
  Empty findings remain `ADDITIONAL_REVIEW_REQUIRED` rather than claiming the
  bounded detector proved that the material is secret-free.
- Add deterministic package-private redaction for every high-confidence secret
  match. The redacted text and canonical record receive separate exact digests,
  parsing recomputes the replacement coverage and source bindings, and both
  matched and no-match results remain explicitly subject to further review.
- Add a digest-bound package-private Data Egress review for protected Source
  Slices. It repeats static admission, enforces `egress/deny-by-default`, meters
  the redacted bytes, and otherwise reports the Broker, destination and secret
  checks still required; it has no approved state and performs no Provider call.
- Add a versioned package-private sensitivity classifier that conservatively
  labels every Source Slice as at least `PROTECTED_SOURCE`, raises sensitive
  paths to `RESTRICTED_SOURCE`, and raises detected secret matches to
  `SECRET_BEARING_SOURCE`. Its digest-bound result cannot authorize egress or
  substitute for a future compiled Security Policy.
- Add one package-private vertical material-review operation that re-reads the
  content-addressed Subject and emits a text-free, immutable record covering all
  seven Source Slice material checks. Containment, raw-source integrity and the
  conservative sensitivity classification are satisfied locally; token,
  Role-need and egress checks remain review-required or rejected, never
  approved.
- Admit an independent Source Slice secret review only from an exact
  Kernel-eligible Analyzer Portfolio and Contribution whose dedicated scope,
  qualification validity, redacted-artifact digests and Host-attested
  independence Evidence all match. Only complete `CLEAR` Evidence satisfies
  `SECRET_REDACTION`; residual secrets reject the check, while missing,
  indeterminate, expired, scope-mismatched or drifted Evidence fails closed.
- Bind that qualified secret-review decision and digest into the Data Egress
  review for the same exact Slice. `CLEAR` removes only the secret-review gap,
  `SECRET_FOUND` rejects egress, and Broker qualification plus destination
  authorization remain mandatory with no approved or Provider-calling state.
- Admit exact Host-attested Egress Broker Qualification and Host Destination
  Authorization records only when their Provider, credential reference, policy,
  destination, category, Source Slice lineage, validity, quota, timeout and audit
  bindings all agree. Complete Evidence advances only to
  `BROKER_INVOCATION_REQUIRED`; no credential, network, or Provider operation is
  performed.
- Add a package-private Attempt-scoped Source Slice Egress Capability that
  re-admits the exact Broker and destination Evidence at issuance, fixes one
  redacted request to the Role Attempt generation, hashed fencing token, policy,
  quota and effective deadline, and invokes only the matching injected Broker
  Adapter. The non-serializable handle is one-use, aborts on settlement or
  timeout, rejects drifted scope and usage, and emits a text-free digest-bound
  success or failure receipt without granting any public or durable authority.
- Add package-private pure Model Invocation settlement for completed Source
  Slice Broker receipts. A Kernel-owned reservation now digest-binds the exact
  Context Grant, Role Attempt generation and fence, egress authorization,
  Broker request, one-request quota, token ceiling and deadline before
  settlement. The module revalidates complete Provider, Role, Prompt, Tool
  Schema, parameter, timing, response-byte and diagnostic lineage, charges
  actual input/output tokens, releases only the unused reservation, and emits a
  text-free protected record. Failed or unverifiable receipts remain rejected;
  no Store write, canonical Bundle admission, production Broker, or public
  capability is added.
- Add package-private content-addressed publication and verified readback for
  settled Model Invocation Records. One canonical immutable Evidence object and
  its digest-bound receipt jointly bind the assessment, Subject, record digest,
  invocation, and exact parent Attempt generation and fence. Identical
  publication is idempotent across platforms, including Windows existing-target
  errors only after exact canonical-byte verification; the publication seam
  exposes no path or body.
- Add package-private relational linking for published Model Invocation Evidence.
  One SQLite transaction binds the exact Assessment revision, Context Grant,
  invocation, Attempt generation and fence, Evidence and publication digests,
  then updates the Current Projection and appends the Revision Journal. Exact
  replay is idempotent; conflicting Evidence, stale state or Subject drift rolls
  back fail closed. Released schema-v1 Stores migrate forward to v2 only after a
  verified content-consistent protected backup under an exclusive migration
  lease, with digest-bound migration history.
- Add package-private durable Role Attempt start and successful completion. Each
  immutable record binds the exact Assessment revision, Context Grant, Attempt
  generation and fence, Role, Provider/model, Prompt and Tool Schema digests,
  parent lineage, budget, milestones and result counts. Start and completion
  atomically update the Role Card projection and Revision Journal; exact replay
  is idempotent, while stale fences, revisions or conflicting results roll back
  fail closed. Schema v3 adds the Role Attempt aggregate and a composite foreign
  key from every Model Invocation Evidence link to its exact RUNNING Attempt;
  admission also revalidates the protected invocation's Role, Provider/model,
  Prompt and Tool Schema lineage against that Attempt.
  Schema-v1 Stores advance through separately backed-up and verified v2 and v3
  migrations; a v2 Store containing legacy links is rejected because its missing
  Attempt records cannot be safely inferred. Session spawning, ADR 0197 Evidence
  Links, canonical Bundle admission and a public API remain outside this slice.
- Extend durable Role Attempt settlement with explicit `FAILED` and `CANCELED`
  terminal states. A required Role failure now freezes its exact failure code,
  usage and partial counts, and—only after every peer Attempt is non-RUNNING—
  atomically changes the Assessment to `BLOCKED`. The public projection exposes
  an identified `ROLE_EXECUTION` blocker that requires authorized Resume.
  Assessment cancellation keeps RUNNING Attempts fenced until the
  caller proves quiescence, then cancels their aggregates and Role Cards in the
  same terminal revision. Exact replays remain idempotent; stale fences, late or
  conflicting terminal results, missing/different/non-terminal parents, and a
  recovery Attempt without its failed parent lineage all fail closed. Resume
  preserves the old terminal record and permits only a new Attempt identity for
  the same Role definition. Automatic execution-graph scheduling, production
  session spawning, and per-Role cleanup proof remain outside this slice.
- Add a package-private `RoleContributionV1` terminal-proposal contract. Its
  canonical digest binds the Assessment, Subject, Context Grant, exact Role
  Attempt generation and fence, Role Definition, every Model Invocation record
  and response digest, structured hypotheses, Candidate Findings, Coverage
  observations, Evidence context and requests, challenges, Follow-up Requests,
  limitations, uncertainty, completion disposition, and exact aggregate usage.
  Strict parsing rejects unknown authority-bearing fields, duplicate or dangling
  references, non-canonical or unsafe Source Anchors, usage drift, oversized
  contributions, and digest tampering. The pure contract itself creates no
  durable side effect, Finding, Coverage resolution, Verdict, Risk Acceptance,
  Provider call, or public capability.
- Add package-private durable Role Contribution admission. Schema v4 stores the
  protected canonical Contribution separately from its compact, digest-bound
  Assessment projection and relates both to the exact Role Attempt generation.
  Admission requires a current RUNNING Assessment and Attempt, an exact Context
  Grant and Subject, every and only the already-linked Model Invocation Evidence
  record, exact response digests and token usage, and the Attempt budget. Exact
  replay is idempotent; stale revisions, missing or extra invocations, lineage
  drift, duplicate Attempt contributions, cancellation, or budget overflow roll
  back fail closed. Successful Role Attempt completion now cites the admitted
  Contribution and derives its disposition, request/token use, Evidence count,
  and Candidate count from that immutable record instead of caller-supplied
  summaries. No Finding, Coverage Resolution, Verdict, Risk Acceptance,
  Provider call, public API, or automatic session scheduling is added.
- Add package-private governed Role output format repair. A digest-bound plan
  predeclares exactly one distinct, deterministic, one-request repair
  invocation within the remaining Context Grant token budget. The protected
  request contains only the original invalid response, the package-owned
  authority-free Role Contribution payload schema, and fixed syntax-only
  instructions; its exact digest must match the repair Model Invocation Record.
  Admission requires both invocation records to bind the same Assessment,
  Context Grant, Role Definition, Attempt generation and fence, requires the
  repair to follow the original with the declared Provider/model, prompt,
  parameters and budget, and accepts only a strict payload whose ordered JSON
  scalar sequence is identical to the original. The Service then supplies the
  trusted Contribution identity, lineage and exact two-call resource use and
  emits a text-free repair record. Valid original output, non-JSON extraction,
  semantic scalar drift, a second invocation identity, malformed repaired
  output, authority fields, raw-byte mismatch, or lineage/budget drift fails
  closed. This slice adds no Provider Adapter, Store write, automatic retry,
  public API, Finding, Coverage Resolution, Verdict, or Risk Acceptance.
- Persist governed Format Repair authority and results inside the Role Attempt
  aggregate boundary. Schema v5 stores at most one exact predeclared plan and
  one text-free admitted result per Attempt generation. The plan is committed
  atomically with Attempt start and cannot be added or replaced later; repair
  Evidence must follow the original invocation, the result requires both exact
  durable Evidence links, and Contribution admission must match the admitted
  repair digest. Exact replay survives Store reopen, conflicting replay and
  post-Contribution Evidence extension fail closed, and released Stores migrate
  through a separately backed-up and verified v5 step. No Provider call,
  automatic retry, public contract, or Control Plane change is added.
- Add package-private pure Role Candidate Admission. The all-or-nothing seam
  reparses the exact Context Grant, admitted Role Contribution and its durable
  Admission Link, binds every Candidate to the Assessment, Subject, Role,
  Attempt generation and fence, contribution revision and digests, and emits a
  separate deeply frozen Candidate and admission digest. Source Anchors must
  match raw-byte-reverified frozen-Subject slices and remain inside their byte
  bounds; Candidate Evidence references must name caller-confirmed durable
  objects. Stale or substituted lineage, drifted source material, unavailable
  Evidence, duplicate anchors or Evidence identities, ambiguous weaknesses,
  and schema or aggregate-bound violations fail closed with fixed diagnostic
  codes. No Candidate persistence, Validation Outcome, Finding, clustering,
  Evidence merging, Provider call, public API, or Control Plane change is added.
- Persist Role Candidate Admission as schema v6 without widening its authority.
  One caller-identified attempt either commits the complete digest-bound batch
  and every Candidate row with one Assessment revision, or commits one
  fixed-code protected rejection diagnostic with no source or claim text.
  Exact success and rejection replay remain idempotent across Store reopen;
  conflicting attempt reuse, stale revision, canceled or non-running state,
  drifted lineage, and partial batch writes fail closed. Released Stores advance
  through a separately backed-up, fully verified and digest-journaled v6
  migration. This adds no public API, Provider call, Validation Outcome,
  Finding, clustering, Evidence Link, Coverage Resolution, or Control Plane
  change.
- Add package-private Role Candidate validation and persist it as schema v7.
  The Kernel-facing pure seam freezes one exact versioned Validation Contract
  from the Candidate weakness/control, Assessment Policy digest and Mode,
  ecosystem, execution boundary, and qualification validity before considering
  any proof. It then derives only `VALIDATED`, `REJECTED`, or `UNRESOLVED` from
  exact caller-confirmed durable Evidence identities, purpose-specific eligibility decisions,
  contract conditions, required negative controls, and provenance-graph
  independence decisions. No or ambiguous Contract, insufficient or dependent
  proof, missing controls, and conflicting claim/Counter-Evidence remain
  unresolved; failure to prove never becomes rejection. Each validation attempt
  first appends its immutable Contract Resolution in one Assessment revision;
  only a later transaction may append the Outcome in the next revision. Exact
  replays are revision-neutral and the current query selects the latest Outcome.
  Reopen re-derives selection and Outcome and rejects row,
  digest, Admission, Journal, or projection tampering. The v6-to-v7 migration has
  its own verified backup and digest-bound history. This adds no public API,
  Provider call, Finding, Coverage Resolution, Evidence merge, ADR 0197 Evidence
  Link, or Control Plane change.
- Fix two unreleased Role Candidate validation defects before any public flow
  uses them. Any eligible, proved, independent claim proof facing any such
  Counter-Evidence now stays `UNRESOLVED` with `CONFLICTING_ELIGIBLE_PROOF`,
  instead of letting the side that met the lineage minimum outvote the other;
  parsing refuses a re-digested Outcome that hides that conflict. The current
  Outcome query now takes the exact Contribution and Candidate identity, so a
  same-ID Candidate from another Contribution can no longer shadow it, and an
  Outcome request that reuses another Candidate Admission's validation attempt
  fails as a typed validation conflict. Schema v7 is unchanged.

## [0.1.0-rc.14] - 2026-09-11

- Upgrade the direct YAML parser dependency to `2.8.3`, the first patched
  release for GHSA-48c2-rrv3-qjmp / CVE-2026-33532 (deeply nested collection
  stack overflow).
- Add regression coverage proving both YAML analyzer entry points fail closed
  on a deeply nested collection without leaking a `RangeError`.

## [0.1.0-rc.13] - 2026-09-11

- Admit DeepSeek Harness `0.1.5-rc.2` into the closed verified compatibility
  set and exact peer dependency disjunction. This repairs fresh npm consumer
  installs that otherwise fail with `ERESOLVE` when the registry selects the
  current Harness release-candidate graph.
- Bind the documented joint installation to
  `dsh-engineering-control-plane@0.1.12`.

## [0.1.0-rc.12] - 2026-09-09

- Resolve packaged release CLI entry points through their real filesystem path
  so npm's POSIX `.bin` symlinks execute binding, collection, assembly,
  qualification, and promotion-handoff commands instead of exiting silently.
  The release-evidence workflow now also fails if collection produces no index.
- Admit DeepSeek Harness `0.1.5-rc.1` into the closed verified compatibility
  set after its dynamically discovered lanes passed every non-admission
  composition check. Admit its Cordis `4.0.2` runtime through the existing
  compatible `4.0.x` line, and keep package peers plus bilingual support
  documentation aligned with the exact-version invariant.
- Admit DeepSeek Harness `0.1.5-alpha.2` into the closed verified
  compatibility set after its dynamically discovered lanes passed every
  non-admission composition check. Adapt the test Inbox double to the public
  Agent contract and preserve Security error codes across Harness's bundled
  ToolRuntime boundary. Keep the package peer range and bilingual support
  documentation aligned with the exact-version invariant.

- Admit DeepSeek Harness `0.1.3-alpha.2` and `0.1.5-alpha.1` into the closed
  verified compatibility set after their dynamically discovered lanes passed
  build and all non-admission joint checks, reaching only the expected
  exact-version invariant. Keep peer declarations and bilingual support docs
  aligned while retaining `0.1.2-alpha.1` as the primary target.
- Bound GitHub Actions supply-chain Candidate emission to the largest set that
  fits the v1 sealed Evidence and bundle-record budgets. Higher-cardinality
  workflows now seal fail-closed with explicit incomplete Coverage instead of
  becoming operationally `BLOCKED` during Evidence publication. Advance the
  corrected Analyzer to version `1.0.1`, method `v2`, and qualification `v2`.
- Add the bundled PURE `security/npm-publish-surface` Policy for
  `REPOSITORY` and `CHANGE` Assessments. It verifies the frozen root
  `package.json` publish identity, public access, explicit files allowlist,
  and containment of `exports`, `main`, `types`, and `bin` targets.
- Independently re-derive the complete npm publish surface Contribution before
  Coverage or Findings become verdict-bearing. Malformed, duplicate, broad, or
  tampered manifest input fails closed; v1 does not claim actual `npm pack`
  contents, file existence, provenance, or dependency safety.
- Add the bundled PURE `security/pnpm-lockfile-integrity` Policy for
  `REPOSITORY` and `CHANGE` Assessments. It verifies the frozen root
  `package.json` and pnpm v9 lockfile, requires an exact package-manager pin,
  exact importer specifier parity, and valid SRI for every package resolution.
- Independently re-derive the complete lockfile Contribution before Coverage
  or Findings become verdict-bearing. Missing or drifted locks produce
  blocking Findings, while malformed, aliased, unsupported, or tampered input
  fails closed without publishing contributed prose or private package names.
- Add the bundled PURE `security/github-actions-supply-chain` Policy for
  `REPOSITORY`, `CHANGE`, and `TARGETED` Assessments. It reads only verified
  frozen workflow YAML, requires explicit read-only token permissions, full
  commit pins for external Actions and reusable workflows, and SHA-256 digest
  pins for container Actions.
- Re-run the complete YAML analysis in an independent package-owned Validation
  Contract before Coverage or Findings become verdict-bearing. Malformed,
  aliased, structurally unsupported, or tampered input fails closed without
  publishing attacker-controlled workflow prose.
- Add a packaged `release:handoff` verifier and a versioned public promotion
  receipt contract. It binds a verified `PROMOTE` qualification portfolio to
  the retained RC tarball, compares a proposed stable tarball entry by entry,
  permits only the exact RC-to-stable version-token transition plus bounded
  README/CHANGELOG release metadata, and emits an explicitly non-authorizing
  receipt without tagging, signing, uploading, or publishing.
- Add a packaged `release:assemble` adapter and side-effect-free qualification
  input contracts. The adapter re-verifies the deterministic proof index,
  binding bytes, candidate identity, and referenced proof-record bytes before
  merging proofs without status reinterpretation into the exact input consumed
  by the existing qualification CLI. It does not qualify or promote a release.

## [0.1.0-rc.11] - 2026-09-05

- Add a manual exact-artifact release-evidence workflow that packs and binds
  one candidate, reuses its retained tarballs for Linux, macOS, and Windows
  profile proofs, and collects the three records with the packaged CLI without
  tagging or publishing.
- Admit DeepSeek Harness `0.1.3-alpha.1` into the closed verified compatibility
  set after its dual-plugin semantic matrix passed outside the exact-version
  invariant; keep peer declarations and bilingual support documentation aligned.
  Harden packed-profile teardown with bounded retries for transient Windows
  `EBUSY`, `ENOTEMPTY`, `EPERM`, and `EACCES` directory locks after Web exits.
- Add strict exact-artifact `ReleaseProofRecordV1` records, optional packed
  profile and real-browser proof emission, and a packaged `release:collect`
  CLI that validates candidate identity, rejects duplicate proof claims, hashes
  the raw record bytes, and produces a deterministic Manifest-ready proof
  index. The current package correctly records Workbench proof as inconclusive
  because ADR 0307 excludes the retired client from this candidate. Supplied
  candidates are proved against the exact installed snapshot, retained-source
  drift fails closed, and Workbench records require an explicit client-shipped
  assertion.
- Add packaged release binding and exact-artifact qualification CLIs. The
  deterministic binder records a clean source `HEAD`, candidate tarball bytes,
  and dependency-lock bytes without manufacturing proof; qualification
  independently rereads those files before assembling the existing Release
  Evidence Manifest, public Security Scorecard, and compact atomic verdict.
  Only a verified manifest plus a `PROMOTE` Release Constitution exits zero;
  valid blocked or incomplete evidence remains auditable and exits non-zero.
- Scope duplicate security-key detection to the root `scripts` property and
  its direct `preinstall`, `install`, and `postinstall` properties, so legal
  dependency package names such as `scripts` or `install` cannot make an
  Assessment indeterminate. Advance the corrected built-in Analyzer to
  version `1.1.1` and qualification `v3` with a new method and qualification
  digest.
- Add fail-closed `TARGETED` Assessments for
  `security/node-package-lifecycle`: the Service freezes and digest-binds the
  complete Subject, requires every explicit relative file or directory to
  exist, and exposes only verified in-target `package.json` slices to the
  bundled PURE Analyzer.
- Seal an existing Target without an analyzable package manifest as
  `INDETERMINATE`, keep npm audit and Gitleaks report policies unsupported in
  `TARGETED` until their external scan scope can be independently verified,
  and qualify the broadened built-in Analyzer as version `1.1.0` under
  qualification `v2`.
- Support DeepSeek Harness `0.1.2-alpha.2` through `0.1.2-rc.1` alongside
  the primary `0.1.2-alpha.1` target as an explicit, verified set: the
  composition invariant admits one coherent supported release, rejects mixed
  supported-package versions, and keeps failing closed on any other Harness
  runtime; peer declarations list the exact versions.
- Read the live Session event log through a capability-tolerant seam that
  accepts both the `Session.events` getter (`0.1.2-alpha.1` to
  `0.1.2-alpha.3`) and its `snapshotEvents()` successor (`0.1.2-alpha.4`),
  failing closed when neither shape is present, and accept both legacy and
  `gateway/`-namespaced typert gateway error codes in Workbench Remote
  negative-path assertions (`0.1.2-alpha.2` namespaced them).
- Add the scheduled Harness Compatibility workflow: daily discovery of the
  official Harness tags feeds an auditable, peeled-commit-pinned matrix that
  also runs for product-code changes and executes the dual-plugin
  joint E2E (Mission, Developer workspace change, CHANGE Assessment, sealed
  submission, Quality Gate with SATISFIED / FAILED / INDETERMINATE
  propagation) plus a packed dual-tarball fresh-profile installation and Web
  probe, across Ubuntu, macOS, and Windows on the primary target and Ubuntu
  on the remaining versions, on Node 22 and 24. Newly published Harness tags
  enter verification automatically and fail closed until admitted; a manual
  dispatch accepts one Harness ref for debugging.
- Run Control Plane-owned Mission assessments as Host-bound `CHANGE` against
  the exact produced workspace, independently verifying branch, baseline HEAD,
  Git status fingerprint, byte-exact produced-change fingerprint, and the full
  resulting tree before any Assessment is created.
- Support exact-commit `CHANGE` Assessments for the bundled Node lifecycle and
  npm audit policies by evaluating the complete frozen head tree as a safe
  superset of the Policy impact cone.
- Build the linked Control Plane and generated Security Assurance package
  entries before fresh-checkout typechecking, removing reliance on stale local
  `lib` artifacts across Linux, macOS, and Windows CI.
- Restore writable modes only while reaping system-temporary test fixtures so
  immutable Subject snapshots remain enforced without causing POSIX teardown
  failures; linked directories are removed without traversing their targets.
- Canonicalize cross-platform Export fixture roots, observe asynchronous
  Delivery to its terminal status, and give shared-runner integration tests
  explicit bounded timeout budgets.
- Make temporary-fixture teardown idempotent under concurrent background
  staging reaping, and keep Assessment-list pagination fixtures sequential.
- Add a bundled PURE npm audit JSON normalization adapter that consumes
  digest-verified `npm-audit.json` Subject slices without executing
  npm or using network authority.
- Independently re-derive npm audit Candidate fields and Coverage from the
  frozen report, bind Evidence producer/path/digest/entries, accept verified
  clean zero-Candidate reports, and fail closed on missing or fabricated input.
- Add a bundled PURE Gitleaks v8 JSON normalization adapter for
  `security/secret-leak-audit`, with exact frozen-report binding and an
  independent entry-for-entry Coverage and Candidate verifier.
- Retain only rule identity, affected path, and location from Gitleaks input;
  discard secret values, matches, source lines, secret hashes, author identity,
  email, and commit prose before Evidence, Findings, Seals, queries, or exports,
  including when a contributed result is rejected as tampered.
- Accept a verified empty Gitleaks report as complete Coverage, map every
  independently validated report entry to a HIGH blocking Finding, and fail
  closed on missing, malformed, contradictory, or fabricated reports in both
  `REPOSITORY` and exact-commit `CHANGE` Assessments.
- Add public Linux, macOS, and Windows CI with a fresh packed-profile
  installation and live Web probe, and make linting part of the release gate.
- Retry transient Windows directory locks while reaping abandoned Subject
  staging trees, with deterministic regression coverage.
- Derive the packed-profile provider-version assertion from the package
  manifest and align the current Harness qualification documentation.

## [0.1.0-rc.10] - 2026-08-31

- Route Subject Freeze Git operations through the Harness-managed subprocess
  capability, including credential-scrubbed environment inheritance,
  tree-scoped cancellation, bounded output and quiescent teardown.
- Preserve configuration and health redaction coverage while constructing
  explicitly fake credential fixtures at test runtime.

## [0.1.0-rc.9] - 2026-08-31

- Route explicit top-level security audit requests through the catalog-first
  Security tool workflow while avoiding duplicate standalone assessments for
  Control Plane-owned work.
- Add the `/security [scope]` Web/CLI command, which submits a normalized
  standalone Assessment request and rejects delegated-role invocation.

## [0.1.0-rc.8] - 2026-08-30

- Re-derive coverage digests and Policy bindings at the seal-readiness seam.
- Bound private evidence and sealed-artifact reads through regular-file handles.
- Reap abandoned Subject staging trees and retry transient Windows publication
  locks without misclassifying them as collisions.
- Enforce evidence-link eligibility and expiry before bounded disclosure.
- Harden evaluation identity/uncertainty bounds, risk-acceptance expiry at the
  actual seal-finalization instant, SQLite schema constraints, and duplicate
  lifecycle-key parsing.

## [0.1.0-rc.7] - 2026-08-30

- Bind Control Plane Assessment start idempotency to the configured Repository
  so a provider reconfiguration cannot alias or orphan another start identity.
- Require explicit Critical and High benchmark strata before effectiveness or
  non-inferiority evidence can be measured.
- Reject multiplicative air-gapped evaluation inputs under one combined work
  budget and replace nested adjudication scans with indexed identity lookups.

## [0.1.0-rc.6] - 2026-08-30

- Keep generic external Analyzer clean claims advisory until an independent
  Evidence verifier can bind their content to the frozen Subject and Policy.
- Derive omitted Host Repository idempotency keys from the full canonical root
  with SHA-256, avoiding truncated reversible path identities.
- Canonicalize and validate Host Repository roots before registration.

## [0.1.0-rc.5] - 2026-08-30

- Reject workspace snapshots that traverse ancestor symlinks/junctions and
  bound file reads to the Subject byte limit.
- Fence all revision-advancing writes and recovery around pending cancellation.
- Recompute release paired comparisons, require pre-registered non-inferiority
  plans, and reject a vacuous margin of `1.0`.
- Require package-issued authority channels and invariant owners; bootstrap
  failures now install a required fail-closed health check.

## [0.1.0-rc.4] - 2026-08-30

- Align the direct-use pair with Engineering Control Plane `0.1.3`, whose
  qualified Web role policies use only tools registered by Harness
  `0.1.2-alpha.1`.

## [0.1.0-rc.3] - 2026-08-30

- Fence direct-use invariant activation on durable Host repository bootstrap.
- Make the Host Repository Provider activation promise reflect registration
  success or failure instead of reporting an active Loader row prematurely.
- Extend the packed Web-profile smoke gate to require one enabled
  `current-workspace` Repository in the real Security persistence store.

## [0.1.0-rc.2] - 2026-08-30

- Add a direct-use Harness bundle for the launcher cwd and enable the Host,
  invariant, Repository Provider, tool, and optional Control Plane rows.
- Resolve Control Plane integration through stable Host repository binding IDs.
- Add bounded Repository selection and Security Catalog model tools.
- Export a Schemastery `Config` schema and qualify Harness `0.1.2-alpha.1`.

All notable changes to this project are documented in this file.

## [0.1.0-rc.1] - 2026-08-29

### Added

- Evidence-backed Security Assessment lifecycle with versioned public
  contracts, immutable receipts and snapshots, revision CAS, idempotency,
  bounded waits, cancellation, restart recovery, and fail-closed persistence.
- Governed analyzer, role, evidence, finding, risk-decision, export, sealed
  bundle, and Assurance Submission flows.
- Dormant-by-default Harness bundle entries, model tools, Typert remote
  adapter, bilingual browser Workbench, runtime invariant, and optional
  Engineering Control Plane provider integration.
- Pure evaluation, release-constitution, public scorecard, evidence-manifest,
  and capability-conformance modules.
- Packed fresh-consumer smoke coverage and packed real-browser Harness E2E.

### Release status

- This is the first v0.1 acceptance candidate. Stable `0.1.0` remains pending
  the manual and platform qualification described in `docs/release-v0.1.md`.
