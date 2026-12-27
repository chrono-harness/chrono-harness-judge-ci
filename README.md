# chrono-harness-judge-ci

[中文](README.zh-CN.md) · [Setup and contribution](.chrono-harness/USAGE.md) · [Product specification](spec/catalog.json)

`chrono-judge-ci` checks original unit results and computes a CI verdict. Use it when you need to find the required units or explain why an aggregate failed. [chrono-ci](https://github.com/chrono-harness/chrono-harness-ci) handles GitHub run and attempt identities, job selection and downloads.

## Get started

Follow the [setup guide](.chrono-harness/USAGE.md), then run `mise exec -- chrono-judge-ci --version` to see the installed release. For standalone use, install the platform binary from a [release](https://github.com/chrono-harness/chrono-harness-judge-ci/releases) and verify it against that release’s SHA256SUMS. The product and tests build independently from this repository’s sources, locked crates.io packages and a fixed Git revision of chrono-bulk. The [mise recipe](.config/mise/conf.d/chrono-harness.toml) pins developer tools and their SHA-256 values.

In a build from this source, use `chrono-judge-ci --help` for English or `chrono-judge-ci --help zh-CN` for Chinese.

Without a subcommand, send the judgment request as JSON on stdin. Read the JSON verdict on stdout. A completed judgment exits 1 for `failed` or `blocked` and 0 otherwise. Request or I/O errors exit 2. Check stderr for `E_REQUEST`, or `E_REQUIREMENTS` on queries.

<a id="ci-输入查询"></a>
## Query CI inputs

Run `chrono-judge-ci requirements-v1` from the checked Git host’s root. Send one JSON object of at most 1 MiB on stdin with `operation`, `profile` and the fields below. Paths are relative to that root. Success returns one JSON object on stdout and exits 0. Invalid input or a failed query writes a diagnostic to stderr and exits 2.

| Operation | Additional fields | Result |
| --- | --- | --- |
| `schedule` | base, candidate, initial | required_units, global_selected, changed paths and Git observations |
| `collect` | base, candidate, initial, manifest | required_units, global_selected, selection explanation and Git observations |
| `full-schedule` | base, candidate | full scheduling requirements and Git observations |
| `full-collect` | base, candidate, context, scope | full collection requirements and Git observations, reading registered transition reports as needed |
| `unit-originals` | profile_sha256, unit, report, transport | unit and report_sha256 after original verification |

When the complete reply including its newline exceeds 8 MiB, the default query keeps the decisions and paths. It replaces `selection_explanation`, `git_facts` and `filemap_git_facts` where present with `evidence_digests` entries keyed by field name. Each gives `bytes` and `sha256` of the compact JSON value. Use `requirements-v1 --full-evidence` to request inline observations for that invocation. A later query observes new processes. The decision fields themselves must fit the caller's budget.

For a prepared verdict over the runner limit, the judge retains Git facts first. If still oversized, it may encode `evidence.selection_explanation` as `chrono-ci-evidence-zstd/v1`. Decode `base64` with standard Base64, then decompress Zstandard under a local size cap. Verify the original JSON byte count `bytes` and `sha256` before use. The runner still enforces its original limit.

For `unit-originals`, supply the original publication `path` and `sha256` in `report`. Set `transport.source_directory` to the upload directory and `transport.directory` to the download directory. Reading the original report checks host limits, digests and preparation receipts.

## Investigate a failed collection

1. Start with `evidence.required_units`. Inspect `collection_failure` for verified entries, outstanding units, missing items and rejections. On success, read `evidence.reports`.
2. Check each producer, path, digest and unit against the same candidate and manifest. Resolve omissions and duplicates before retrying the original request. Keep the failure even if another attempt passed.
3. For an operation with `output_contract`, check the compiled library, dependencies, fixed sources and proof report. A process can exit 0 and still fail source binding. Preserve the files until all processes have ended and their receipts are durable.

## How selection and replay work

The installed `chrono-harness` supplies Git facts for both revisions, original process receipts, retained files and preparation identities. `chrono-judge-routes` supplies unit, plan and receipt queries. Public commands exchange JSON. The product and tests have no registration source dependency. Registration owns snapshot, retention and reference syntax, with their native tests and applicable proofs.

<a id="filemap-fragments--filemap-分片"></a>
### FILEMAP fragments

A partial historical file inventory still blocks ordinary changes. A complete inventory-only repair may add exactly the missing regular-file rows while preserving every existing row, every non-file declaration, all tracked paths and all non-FILEMAP bytes and modes. CI retains the original omissions in `selection_explanation.forward_file_registration`; the new rows enter normal candidate-edge selection alongside all historical edges. The candidate must pass full inventory validation. This narrow transition does not admit content edits, policy changes or incomplete repairs.

Scoped CI reads the configured root FILEMAP and its tracked `filemap.*.json` siblings at each commit. For example, add project-owned file rows to `.chrono-harness/filemap.project.json` beside `.chrono-harness/FILEMAP.json`. A host with a single FILEMAP can keep its current file. File validation, test selection and startup consumption share the registration judge’s `filemap-view-v1` result. If `policy.filemap` selects a custom root outside the registered snapshot, CI obtains its documents from the runner’s `git-facts-v1` operation `filemap-at`.

For scoped CI and full-schedule route selection, a root FILEMAP with `reserved_files` uses the installed registration judge’s `filemap-tree-view-v1`. Each call receives that endpoint’s fixed Git paths and modes. Concrete rows feed inventory and their declared edges feed test and route selection. When a delta touches a reserved file, CI requires the same `reserved_files` in both commits. The registration owner can merge an empty reservation first, then a later change can add the matching file.

[Registration v0.1.27](https://github.com/chrono-harness/chrono-harness-judge-registration/releases/tag/v0.1.27) documents projection of FILEMAP, projects and CI profiles from each commit. In scoped v3, declare units and reports in `policy.units`. Fragments can register project operations and assign plans via `unit_tests`. Each endpoint’s own registrations drive scheduling, execution and collection. Membership changes select the added or removed plans. Moving a report selects all producers of its old and new paths.

### Projects and execution plans

For schema 2 projects, scoped CI checks affected project and script pairs with `chrono-judge-projects check-pairs-v1`, using registered time and output limits. Install the pinned release. Set `program` in the tools registration for projects, routes, registration and FILEMAP, or let scoped CI resolve them on PATH. Full scheduling and collection resolve FILEMAP and routes on PATH. FILEMAP uses mixed to classify changes.

Scheduling uses the registered Git environment. Collection uses the original request and registered historical transition originals. Read `git_facts` for CI’s actual Git calls and `filemap_git_facts` for FILEMAP’s calls. In direct scoped profiles, set fixed values in `policy.environment` and names to inherit in `policy.inherit_environment`. With `registration_config`, use `environment.inherit` in that configuration. Tool observations and operation receipts publish selected inputs.

1. For scoped v4, install registration with `check-documents-v1`. Initial and two-commit checks submit the fixed candidate documents and verify the effective configuration path before checking entry bindings.
2. For endpoints with `configuration_edges`, submit the complete FILEMAP and effective configuration to `configuration-edges-v1`. Include the selected additional edges in impact analysis. Each endpoint retains its own bindings, including v1 rules for historical projects and both sides of retirements and replacements.
3. The candidate host’s `scoped-execution-v1` validates projects, plan limits, scheduling and reference syntax together. Use that call’s original plan and schedule declarations, terminal operations and test owners. With `causal_consumption`, read both startup configurations, check selected production, installation and consumption commands and select evidence tests for affected relationships. The judge checks preparation commands and prerequisites.
4. Scoped scheduling and replay expand operations through `scoped-operations-v1`. Before execution, `prepare-scoped-plan-v1` observes registered tools and builds a plan using request bindings and the report path. Check host root, bindings, tests and scheduling parameters. Pass the plan to `chrono-judge-projects execute-plan-v1`. Check the returned operations and receipts, keep original streams and publish live diagnostics. Record operation and diagnostic failures separately.
5. During collection, expand retained output and submit the whole plan and receipts to the same installed routes using `check-scoped-plan-v1`. Verify plan identity and operations. Process receipt comparisons in plan order, then check proof outputs and unit results. Runner and routes own source inventory and selected-root validation. Scoped scheduling and collection use routes v2 plans. Timeouts above 9007199254740991 travel as decimal strings in plans, observations and receipts. Installed routes restores and validates the full u64.

Both modes send registrations, impacted nodes and ordered operations to `source-plan-v1`. Check returned commits and Git bindings, append reads in execution order to `git_facts` and propagate route errors.

### Full checks and historical transitions

The judge uses `chrono-bulk` for Registration, FILEMAP, Routes and Projects queries. Callers can use it for `requirements-v1`, including `--full-evidence`. The caller sets `CHRONO_BULK_V1` for one child. Requests and replies independently use pipes below 64 MiB and within the respective stream budget. Otherwise an 80-byte receipt binds a private file to the call, operation, direction, file identity, length and SHA-256. Reject a corrupt receipt or a failed child without repeating the operation. A caller with no offer still uses stdin and stdout.

For prepared `chrono-ci-judge/v1` and `chrono-ci-judge/v2` requests, a Runner that reads verdict originals can set `observations.ci_response_original` to `chrono-ci-response/v1`. Keep `git_facts_directory` and `git_facts_output_limit_bytes`. Without this offer the judge uses the existing response format. After retaining Git evidence and compacting the selection explanation as needed, the judge stores the complete JSON with LF if it exceeds stdout or reaches 64 MiB. A single `ci.response-original` result preserves the status. `evidence.response_original` gives the preparation path, length including LF and SHA-256. The reader rejects originals above 64 MiB, conflicting or recursive receipts, expired files and mismatched headers. Collection charges the report, streams and nested originals against the same report budget and keeps the actual stdout. A receipt that cannot fit is an error. Never rerun a unit to obtain a missing response.

Bulk transfers have a 256 MiB ceiling per direction. The requirements request remains limited to 1 MiB. Registration’s full scheduling and collection replies still use at most twice the stream budget up to 128 MiB. The judge retains the private `CHRONO_CI_TRANSITION_FILE` and `CHRONO_CI_COLLECTION_FILE` transport for installed producers and rejects competing reply files. Process output, evidence and report budgets remain in force.

Full scheduling calls `chrono-harness git-facts-v1` on PATH. One runner session supplies both configuration checks, snapshots and Git process records. The candidate snapshot’s effective configuration selects timeout and output limits. Full scheduling and collection call `full-operations-v1` with interpreted registrations and current test bindings, including historical results. Scheduling checks all unit assignments. Collection replays operation order. Validate registered paths and parents before resolving links through the OS and comparing canonical paths. For Verus, compare paths, JSON versions and digests before reading the actual files and checking SHA-256. Keep original read errors.

With `policy.registration_config`, scoped DELTA calls registration’s `ci-transition-v1` (available since v0.1.0-alpha.20). Check commit identities and retired tests, preserve historical transitions and costs, and record additional Git processes in order. Since v0.1.0-alpha.21, full scheduling rejects historical configurations requiring a decoder. Full collection requests only migration units actually selected by registration from the original report provider. Scoped startup consumption uses methods, plans and owners from one endpoint check. Query tests affected by resource or output contention only when schedule declarations change.

### Results and diagnostics

Register local artifacts in `policy.artifacts` by full filename or directory with a trailing slash. Reporting, collection and transport use registered directories.

Set `global_execution_evidence: "retained-results/v1"` in policy to retain global results. For each actual execution, find `result.json` beside `launch.json` and verify the complete receipt against stdout, stderr and launch originals. Read path, byte count and SHA-256 in `evidence.executed[].result_original`. Archive the directory with the host check. The result and three originals together must fit `collection_limits.report_bytes` per operation (default 64 MiB). Independent units still return transferable receipts for collect.

For `execution_diagnostics: "chrono-log-stderr/v1"`, install chrono-diagnostics with `trace-events-v1`. Set the path in the same bound `policy.tools` or use PATH. Explicit streams, rotating host files and business receipts can coexist. Log write failure produces a separate check result while preserving the business exit and original receipt.

<a id="单元汇总与准备条件的证明"></a>
## Verify aggregation and preparation

Run `mise exec -- ./check.sh` at this repository’s root. Git changes select the real library build, native tests and separate pinned Verus runs for applicable product and test roots. Check compiler dependency lists, execution receipts and original output for each root.

| Production root | Caller and obligation | Independent expectations |
| --- | --- | --- |
| `verified_collection.rs` | `collect.rs` and `lib.rs` reduce unit results and check selected operations, result sets and execution status | `judge-ci-tests/tests/verified_collection.rs` |
| `verified_consumption.rs` | `consumption.rs` checks preparation commands and required verification steps against registration | `judge-ci-tests/tests/verified_consumption.rs` |

<a id="本仓本地检查的清理"></a>
## Retain evidence and clean up

A worktree lease spans the entire local check. Under `.chrono-harness/state/`, look in `preparation/` for preparation inputs and original reports, `admission/` for unit results and `collection/` for aggregation. Proof libraries and compiler dependency lists remain in `admission-proofs/` through native consumption and receipt handoff. Native builds use `native-check/`. Copy evidence you still need to durable storage before daily cleanup.

From the primary checkout, run one maintenance pass with

```sh
mise exec -- chrono-worktree maintain --host-root . --config .chrono-harness/worktree.json
```

An exclusive worker checks identity, leases and source preservation before reclaiming eligible outputs. A calendar batch shares one deadline. When running with an exclusive lease, the scheduler reclaims registered idle directories. Inspect and transfer earlier contents before explicitly taking over directories predating registration. Ordinary task worktrees idle for 24 consecutive hours can be reclaimed after preserving unique sources. Retain originals still in use. Rotate worktree logs and disposition reports after the one-day window and once current readers finish. mise holds the shared packages. The repository’s bin/ contains links.

Update behavior, acceptance and dependencies with implementation PRs. At the [project entry](https://github.com/chrono-harness/chrono-harness-main) run `mise exec -- chrono-spec list judge-ci`. See the [catalog](spec/catalog.json) and [SPEC protocol](https://github.com/chrono-harness/chrono-harness-main/blob/dev/spec/graph.md).
