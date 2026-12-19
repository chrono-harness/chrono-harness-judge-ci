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
