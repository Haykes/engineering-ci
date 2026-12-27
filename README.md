# Engineering CI

A reusable GitHub Actions workflow for pull requests. The calling repository owns its run, job logs, annotations and HTML summary. Checks run in sequence on a fresh GitHub-hosted Ubuntu runner.

## Connect a project

1. Review a release commit in this repository. Use its full 40-character SHA.
2. Run `python3 -IB tools/render_caller.py COMMIT_SHA DEFAULT_BRANCH` from this checkout. The command only prints YAML.
3. Save that output as `.github/workflows/quality.yml` on a **work branch** of the project. If that path already exists, review the differences first.
4. Open a pull request against the project's default branch. Confirm the selected stages and the full-history scan in the run logs. Review any existing deployment workflows before enabling new events.
5. Upgrade or roll back through a PR changing the pinned SHA. Central changes take effect only after a project updates its pin.

The example contains a placeholder. Generate the caller before installing it. This workflow is for public repositories only. Both the caller and the shared job check repository visibility before requesting a runner. Private repositories and events without a public visibility value are skipped. The caller sends no secrets.

## When checks run

- Open, reopen, update or mark a pull request ready for review, including documentation changes.
- Merge to the default branch. GitHub runs the resulting push through the same checks.
- Request checks on a merge group.
- Choose **Actions → CI · Quality & Security → Run workflow** once the caller is on the default branch.

Gitleaks checks the available Git history on installation, manual runs and invalid comparison ranges. Normal updates use the incoming range. A failed scan or malformed report blocks the job. Each reviewed exercise finding stays visible as a warning only during full-history scans, for its exact repository, commit, file, line, rule and fingerprint after the removal commit. Duplicate findings, new commits and build output remain blocking. A historical review does not revoke a key.

## Coverage

The workflow selects stages from tracked files and manifests. Missing required reports, failed test commands, new PHPStan issues, high-severity dependency findings and security failures block the job. Missing advisory data is visible in the report.

- **Source** — Git history, sensitive files, workflow validation, Dockerfiles, Compose, ShellCheck, PHP, JavaScript and HTML assets.
- **PHP** — Composer locks, Symfony configuration, Doctrine mappings, PHPUnit, PHP line coverage, PHPStan and PHP CS Fixer where applicable.
- **Node.js** — npm locks, ESLint, TypeScript, Vitest, Playwright and distribution scans where configured. npm installation scripts are disabled.
- **Flutter** — package resolution, dependency scanning, analysis, tests and web builds when detected.
- **Advisory** — PhpCodeArcheology for each tracked PHP `src/` tree, including nested applications. Each component is compared with its own base revision. Biome checks web files and jscpd measures duplication and complexity by language.

Review uncommon layouts, nested package workspaces and unsupported test frameworks before rollout. The inventory supports up to 32 manifests and expects separate npm or Composer locks. Projects with no recognized tests are identified in the report. Language detection alone does not establish test coverage.

## Security and verification

The shared job checks out its scripts at the revision of the called workflow. Project and policy use separate directories. Both checkouts disable stored credentials. The caller and reusable workflow request only read access to repository contents. No inherited secrets, deployment environment, self-hosted runner or privileged event is required.

Application tests and builds execute project code on the disposable runner. They share that runner with other steps. Review workflow changes before merging, especially permissions, external actions, plugin lists and dependency updates. Keep deployment credentials and production network access outside this job. Use only the standard Ubuntu runner. Do not add hosted jobs for private repositories, larger runners, artifact uploads or cache storage. These workflow checks cannot limit account billing for other workflows.

For fresh Next.js 15.5 builds, CI seeds the preview and server action caches with random test keys. Gitleaks still scans every output. Only exact matches against the current job's values at the reported server metadata positions are advisory. Other values, client bundles, tracked files and pre-existing caches retain their usual checks. Never deploy this test output.

Run the offline regression tests from the repository root with Python 3.10 or later.

```sh
python3 -IB tests/checks_test.py
python3 -IB tests/workflow_test.py
actionlint .github/workflows/*.yml
```
