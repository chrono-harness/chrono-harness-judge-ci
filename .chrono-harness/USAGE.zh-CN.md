# chrono-harness-judge-ci 使用说明

[English](USAGE.md) · [产品指南](../README.zh-CN.md) · [中文贡献说明](../CLAUDE.zh-CN.md)

组件的用途、开发仓库和示例见 [Chrono Harness 用户与开发者入口](https://github.com/chrono-harness/chrono-harness-main)。

核对执行单元的原始结果并汇总 CI 状态。

开发分支为 `dev`。日常 PR 合入开发分支，正式版从 `main` 发布。

首次检出运行 `mise trust` 和 `mise run harness-setup`。本仓默认安装策略为 `pinned`。固定配方读取 [.config/mise/conf.d/chrono-harness.toml](../.config/mise/conf.d/chrono-harness.toml)。模板答案 `tool_versions` 可以为每个工具选择 stable、preview 或精确标签。临时运行 `CHRONO_TOOL_CHANNEL=preview mise run harness-setup` 会为已选组织工具安装各自最新测试版，也可以把 `preview` 换成 `stable` 或精确的 `v` 标签。再次运行普通安装即可恢复本仓选择。本仓 CI 由 `.chrono-harness/ci/install.sh` 安装登记的检查工具。各分支、标签和 detached HEAD 使用相同规则。

开始任务时运行 `mise run harness-setup` 刷新根指南，同步失败时保留原有规则，恢复网络后重试。成功后重新阅读本仓的 `AGENTS.md` 或 `CLAUDE.md`。完整规则和本仓开发步骤见根 [CLAUDE.md](../CLAUDE.md)。

用 `mise exec -- chrono-pr pr-reminders` 查看本地提醒，再运行 `mise exec -- chrono-pr pr-status --pr NUMBER --head-sha SHA` 查询 GitHub。使用[中文 PR 模板](../.github/PULL_REQUEST_TEMPLATE.zh-CN.md)向 `dev` 提交，在 PR 和落地提交上分别核实 `check`。

## 本仓验证

产品位于 [`crates/judge-ci`](../crates/judge-ci)。原生测试位于 [`crates/judge-ci-tests`](../crates/judge-ci-tests)。在仓库根目录运行 `mise exec -- ./check.sh` 按 Git 变更检查 CI 原件准入与汇总的证明与原生消费者。汇总读取固定候选的单元原件。
