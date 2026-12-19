<a id="chrono-harness-judge-ci-使用说明"></a>
# Work on chrono-harness-judge-ci

[中文](USAGE.zh-CN.md) · [Product guide](../README.md) · [Project directory](https://github.com/chrono-harness/chrono-harness-main)

## Set up a checkout

Use `dev` for development and pull requests. Stable releases come from `main`. With mise installed, run these commands at the repository root.

```sh
mise trust
mise run harness-setup
```

Setup installs the [pinned versions and platform checksums](../.config/mise/conf.d/chrono-harness.toml) and refreshes [CLAUDE.md](../CLAUDE.md), also available at [AGENTS.md](../AGENTS.md). Reread the guide after setup. If synchronization fails, the previous rules remain available. Restore access to the upstream source and run setup again.

[Template answers](template-answers.yml) select the pinned policy. The `tool_versions` map accepts `stable`, `preview` or an exact release tag per tool. For a temporary switch, run `CHRONO_TOOL_CHANNEL=preview mise run harness-setup`. This selects the latest preview of each selected organization tool. Substitute `stable` or an exact `v` tag when appropriate. Repeat ordinary setup to restore the repository selection. [The CI installer](ci/install.sh) installs the registered check tools. Version selection applies equally to branches, tags and detached HEAD.

<a id="本仓验证"></a>
## Check a change

The [product](../crates/judge-ci) and [native tests](../crates/judge-ci-tests) build independently. Run `mise exec -- ./check.sh` at the repository root. The Git changes determine which proofs and native consumers to check for CI admission and aggregation. The aggregate reads the original unit outputs for the pinned candidate. On failure, inspect the original receipts and [recovery instructions](../README.md) before retrying.

Use `mise exec -- chrono-pr pr-reminders` to find outstanding work. Query GitHub with `mise exec -- chrono-pr pr-status --pr NUMBER --head-sha SHA` using the PR number and full head commit. Use the [default PR template](../.github/PULL_REQUEST_TEMPLATE.md) or [Chinese template](../.github/PULL_REQUEST_TEMPLATE.zh-CN.md). Submit against `dev` and verify the required `check` on the PR and on landing.

<a id="本地工作树维护"></a>
## Maintain local worktrees

In the primary checkout, `mise run harness-setup` installs or refreshes maintenance every two hours for this clone using the [pinned worker](maintenance-worker.toml). CI and linked checkouts skip installation. To skip this installation only, use `CHRONO_WORKTREE_TIMER=off mise run harness-setup`. Remove an existing service in the primary checkout with `mise exec -- chrono-worktree host-maintenance-uninstall --host-root . --label-prefix chrono.worktree`.

After upgrading, run `mise exec -- chrono-worktree status --host-root .` to inspect registrations and protections. Existing registrations remain unchanged. Review ownership, outstanding work and the [cleanup policy](cleanup.json) first. In the primary checkout set path to each registered checkout’s absolute path and run `mise exec -- chrono-worktree migrate --host-root . --path "$path" --adopt-cleanup-policy` separately. If refused, preserve the files and follow the receipt.

The previous policy evaluated reuse and deletion 23 and 24 hours after creation. Both now require 24 consecutive idle hours since first observation, managed use and last write. Take a lease for read-only access. Preserve active or unidentified work, undelivered diagnostics and unsuccessful preservation attempts. Maintenance keeps the original branch. Use original_ref, index_ref and retained_ref in the source_preservation receipt to [restore and compare in a fresh directory](https://github.com/chrono-harness/chrono-harness-example/blob/4f6083cd8f3e1ee8147cf6ff7ed9ef2041fd7d55/README.md#L50).
