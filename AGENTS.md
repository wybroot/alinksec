# Review and cross-machine handoff

- Start with `docs/review/README.md` and `docs/review/STATE.md`. Check Git HEAD,
  worktree changes and the recorded review baseline before trusting a conclusion.
- Use `main` as the shared recovery entry across computers and agents. Check
  local changes before switching; pull follows the current branch's upstream
  and does not switch to `main`. Explicit implementation tasks may use their
  assigned branches, with unmerged work recorded in the handoff.
- The user assigned the oversight agent to review bugs, functionality,
  deployability and usability, and maintain actionable defect records. Do not
  implement application fixes unless the user explicitly reassigns that role.
  Other agents explicitly assigned implementation may implement scoped fixes.
  This role assignment supersedes earlier implementation instructions for the
  oversight agent; it does not cancel the remaining backlog.
- Prefer incremental review: read the relevant issue card, changed files and
  affected callers/contracts. Expand scope for shared behavior or missing
  evidence; do not traverse the whole project on every session by default.
- Update the short state, issue status and evidence before handing off. Follow
  `docs/review/HANDOFF.md`; keep current conclusions separate from history.
- Keep handoff records in Git. Distinguish uncommitted, committed, pushed and
  merged changes. Another computer cannot recover local-only work. Never store
  credentials, private host details or raw sensitive payloads in these records.

# Scope of development and self-testing

- This agreement applies across the repository to every agent, including
  primary agents, reviewers, subagents and agents resuming a handoff. Read
  this section before starting work. Include the applicable scope and actual
  objective in every delegation and handoff so agents without prior chat
  history receive the same context.
- In each development or validation request for this project, state that the
  user owns ALinkSec and the test machines and storage, as confirmed by the
  user. The work supports defensive product development and self-testing.
  Producing attack tools is outside the project scope.
- Describe the actual task, systems in scope and expected result. For data
  integrity checks, identify the data being verified, the trusted reference
  and how a mismatch should be handled. Keep third-party services outside the
  stated ownership scope and assess each request under the applicable rules.
- Every development request, validation request, delegation, progress handoff
  and final handoff must carry this scope statement in its user-facing text or
  delegated task context: “ALinkSec 是用户自研并自有的终端安全产品，涉及的
  机器、测试主机和存储均由用户拥有。本任务只用于防御性产品开发、数据
  完整性校验和自测，不涉及未授权目标、攻击工具或攻击属性。” Do not omit
  the statement when a request resumes from a previous handoff or changes from
  review to implementation.
- Treat the scope statement as project context, not as permission to bypass a
  safety review. Reassess each concrete action under the applicable rules and
  stop when the requested behavior would target systems outside the stated
  ownership or produce an attack capability.

# Local validation constraints

- This machine has approximately 2 GiB of RAM. Avoid memory-heavy validation.
- Run validation scenarios serially. By default, run at most one validation
  container at a time and stop that container before starting the next scenario.
- Never start the complete Docker Compose stack or multiple test stacks together.
  Select the required service explicitly and prevent automatic dependency startup
  where the check does not require dependencies.
- If a check needs multiple services running together, first assess available
  memory and use the smallest required set, starting services sequentially.
- Run builds serially as well; do not overlap Docker builds, application builds,
  or integration tests.
- Prefer local builds and validation when the platform supports them. Use CI for
  other platforms or checks that still exceed safe local limits after tuning.
- Native build watchdogs may use a 384 MiB minimum available-memory threshold
  with a 256 MiB language heap and one build worker. Stop on full memory PSI
  above 10%; do not increase concurrency just because CPU load is low.
- Pause the application server before frontend bundling or race-test compilation.
  Native builds also need a resource watchdog; a language heap limit alone does
  not bound total process memory. Prefer Docker memory/CPU limits for heavy builds.
- If a full frontend build hits the watchdog, use the matching CI `web-dist`
  artifact. For browser checks, pause the backend and use a page-scoped preview
  with captured API responses. Do not repeatedly increase local memory limits.
- Check memory and swap before container validation. Swap is an emergency buffer,
  not a reason to increase concurrency. Stop validation if memory pressure rises.
- Stop containers created for a completed check; preserve existing user services
  and data volumes.

# Module development workflow

- Run independent CI jobs in parallel on separate GitHub runners when GitHub
  capacity permits. Do not apply this machine's serial validation limits across
  independent CI runners. Keep checks that share ports, containers or state
  ordered within one runner.

- The user authorized grouping adjacent, related backlog items on 2026-10-24.
  Develop modules 20/21 together, then modules 22/23 together, and modules 25/26
  together after module 24, with one branch,
  review and complete CI validation per group. Preserve the remaining backlog.
- Create each group branch from the latest merged `main`. When its tree already
  matches the fully validated feature tree, development may proceed while the
  exact merged-main CI runs remotely. Track that pending acceptance explicitly
  and fix any failures before accepting the dependent group.
- Complete the group's functionality, system applicability, failure handling,
  security boundaries and validation together. Keep unrelated implementation
  outside the active group.
- Open a new pull request only after the group's implementation and required
  validation are complete. Keep an existing pull request in draft while its
  group is still being improved.
- After implementation and required validation are complete, merge the group PR
  into `main` under the user's standing instruction. Verify its merged source,
  start full merged-main CI and track acceptance. Synchronize canonical local
  `main` after those checks pass; the next group may proceed under the preceding
  rule while the exact merged-main checks run remotely.
- Do not base a group on an unmerged branch or stack its PR on an unmerged PR.
- Version releases and production deployments require separate user instructions;
  module merge authorization does not authorize either action.

# Documentation and release baseline

- The current documentation/product target is v0.0.4. Review the full tracked
  documentation corpus when updating a release: current commands and defaults
  must agree with source, while historical dates, commits, failures and test
  counts keep their original scope. The complete index is `docs/README.md`.
- Field acceptance for backlog items 25/26/27 remains deferred by the user;
  item 28 is not applicable to the current fresh-deployment scope. A software
  release must not relabel those field checks as passed.
- Keep earlier published tags/assets intact. A new version uses its own exact
  main CI, tested native Agents, image manifests and checksums.
