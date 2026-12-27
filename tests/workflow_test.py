"""Offline regression tests with synthetic repositories and no external dependencies."""

import json
import os
import re
import subprocess as sp
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci/quality"))
import advisory
import checks
import plan

ROOT = Path(__file__).resolve().parents[1]
workflow = (ROOT / ".github/workflows/quality.yml").read_text()
caller = (ROOT / "examples/quality.yml").read_text()
verification = (ROOT / ".github/workflows/verify.yml").read_text()
for source in (workflow, caller, verification):
    # Check every job, before runner selection, including the integration test.
    jobs = re.split(r"^  [a-z]+:\n", source.split("\njobs:\n", 1)[1], flags=re.MULTILINE)[1:]
    assert jobs
    for job in jobs:
        assert job.startswith("    if: github.event.repository.visibility == 'public'\n")
    for runner in re.findall(r"^    runs-on: (.+)$", source, re.MULTILINE):
        assert runner == "ubuntu-24.04"
    assert not re.search(r"actions/(?:cache|upload-artifact)|package-manager-cache: true", source)
    assert "contents: read" in source
    assert not re.search(
        r"secrets:|secrets\.|pull_request_target|write-all|: write|self-hosted|\bdeploy\b", source
    )
assert "workflow_call:" in workflow and "workflow_dispatch:" in caller
assert workflow.count("persist-credentials: false") == 2
assert "workflow_repository" in workflow and "workflow_sha" in workflow
assert "working-directory: project" in workflow and "path: policy" in workflow
assert "fetch-depth: 0" in workflow and "package-manager-cache: false" in workflow
for ref in re.findall(r"uses: ([^\s]+)", workflow):
    assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), ref
steps = re.findall(r"checks\.py ([a-z]+)", workflow)
assert steps == [
    *plan.CORE,
    "docker",
    "php",
    "js",
    "shell",
    "html",
    *checks.ADVISORY,
    *plan.PHP,
    *plan.NODE,
    "flutter",
    "summary",
]
for block in workflow.split("      - name: ")[1:]:
    found = re.search(r"checks\.py ([a-z]+)", block)
    if found:
        stage = found[1]
        assert ("continue-on-error: true" in block) == (stage in checks.ADVISORY)
        if stage not in ("inventory", "summary"):
            assert f'"{stage}"' in block
print("OK · read-only permissions, pinned actions, checkout isolation and ordered stages")

with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    manifests = {
        "composer.json": {"require-dev": {"phpstan/phpstan": "*", "friendsofphp/php-cs-fixer": "*"}},
        "package.json": {"devDependencies": {"@playwright/test": "*"}},
    }
    paths = {
        Path(p)
        for p in (
            "src/Test.php",
            "tests/A/UnitTest.php",
            "bin/console",
            "symfony.lock",
            "tests/e2e/test.js",
            "script.sh",
            "docker/php/Dockerfile",
            *manifests,
        )
    }
    for path in paths:
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(json.dumps(manifests.get(str(path), {})))
    selected = plan.detect(paths, plan.PILOT, "a" * 40)
    assert selected["stages"] == [
        s for s in steps if s not in {"html", "eslint", "tsc", "vitest", "build", "flutter", "summary"}
    ]
    assert len(selected["stages"]) == 21
    assert selected["projects"][0]["reference"].startswith("79a0dd7b")
    assert selected["projects"][1]["calculator"]
    assert selected["php_version"] == "8.2"
    assert not selected["projects"][1]["serve_php"]
    for version, expected in (("8.4.0", "8.4"), ("8.4", "8.4"), ("8.4\nbad=1", "8.2")):
        Path("composer.json").write_text(json.dumps({"config": {"platform": {"php": version}}}))
        configured = plan.detect(paths | {Path("public/index.php"), Path("phpstan.neon.dist")},
                                 "Haykes/Argentia", "a" * 40)
        assert configured["php_version"] == expected
        assert configured["projects"][1]["serve_php"]
        assert configured["projects"][0]["stan"]
    Path("composer.json").write_text(json.dumps(manifests["composer.json"]))
    simple = plan.detect({Path("README.md")}, "example/other", "a" * 40)
    assert not simple["projects"] and simple["stages"] == [*plan.CORE, "duplicates"]
    Path("app").mkdir()
    Path("app/package.json").write_text(
        json.dumps(
            {
                "devDependencies": {"eslint": "*", "vitest": "*", "typescript": "*"},
                "scripts": {"lint": "ignored", "build": "ignored"},
            }
        )
    )
    paths.update(
        Path(p)
        for p in [
            "app/package.json",
            "app/tsconfig.json",
            "pubspec.yaml",
            "index.html",
            "vendor/ignored/package.json",
        ]
    )
    multi = plan.detect(paths, "example/other", "a" * 40)
    assert len(multi["projects"]) == 4 and multi["stages"] == steps[:-1]
    assert all("known_phpstan" not in p and not p.get("calculator") for p in multi["projects"])
    print("OK · 22 pilot stages, no inherited exceptions, multi-component detection and minimal project")

with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    project = root / "project"
    project.mkdir()
    os.chdir(project)
    for cmd in (
        ["init", "-b", "fixture"],
        ["config", "user.name", "Test"],
        ["config", "user.email", "ci@example.invalid"],
    ):
        sp.run(["git", *cmd], check=True, capture_output=True)
    (project / "README.md").write_text("Example")
    (project / "ci").mkdir()
    (project / "ci/quality.json").write_text('{"stages":["summary"]}')
    (project / "plan.py").write_text('raise RuntimeError("untrusted module")')
    route = Path("app/posts/[id].tsx")
    route.parent.mkdir(parents=True)
    route.write_text("export const id = 1;")
    assert checks.safe_path("app/[[...slug]]/page.tsx") == "app/[[...slug]]/page.tsx"
    for rejected in ("../outside.tsx", "dir/../x", "/etc/passwd", "src/a,other", "x::notice", "x\ny", "src/*"):
        assert not checks.safe_path(rejected)
    sp.run(["git", "add", "."], check=True)
    sp.run(["git", "commit", "-qm", "fixture"], check=True)
    checks.ROOT = project
    for check in ("web", "duplicates"):
        files = advisory.snapshot(checks, "HEAD", check, root / check)
        assert str(route) in files
        assert (root / check / route).read_bytes() == route.read_bytes()
    print("OK · literal Next.js dynamic routes, traversal and workflow command guards")
    env = dict(
        os.environ,
        GITHUB_REPOSITORY="example/sample",
        GITHUB_OUTPUT=str(root / "outputs"),
        RUNNER_TEMP=work,
        BASE_SHA="0" * 40,
        GITHUB_STEP_SUMMARY=str(root / "report.md"),
        JOB_STATUS="success",
    )

    def run(stage, code):
        result = sp.run(
            [sys.executable, "-IB", str(ROOT / "ci/quality/checks.py"), stage],
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == code, (stage, result.returncode, result.stdout, result.stderr)

    run("inventory", 0)
    outputs = dict(line.split("=", 1) for line in (root / "outputs").read_text().splitlines())
    assert outputs["php_version"] == "8.2"
    active = json.loads(outputs["stages"])
    assert active == [*plan.CORE, "web", "duplicates"]
    run("security", 0)
    run("quality", 0)
    run("summary", 1)
    state = root / "quality-results"
    for stage in ("actions", "secrets"):
        (state / (stage + ".json")).write_text(json.dumps([[stage, "OK", "—", "Synthetic result."]]))
    run("summary", 0)
    assert "advisory report incomplete" in (root / "report.md").read_text()
    (state / "secrets.json").write_text(json.dumps([["Gitleaks", "Failed", "—", "Synthetic failure."]]))
    run("summary", 1)
    (state / "secrets.json").write_text(json.dumps([["Gitleaks", "OK", "—", "::error::unsafe"]]))
    run("summary", 1)
    print("OK · source isolation, required results, advisory gaps and invalid reports")

for branch, revision, valid in (
    ("develop", "a" * 40, True),
    ("master", "b" * 40, True),
    ("main", "c" * 40, True),
    ("main", "0" * 40, False),
    ("main", "latest", False),
    ("main\n  push:", "a" * 40, False),
    ("**", "b" * 40, False),
):
    generated = sp.run(
        [sys.executable, "-IB", str(ROOT / "tools/render_caller.py"), revision, branch],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    assert (generated.returncode == 0) == valid
    if valid:
        assert f"branches: ['{branch}']" in generated.stdout and f"@{revision}" in generated.stdout
        assert "REPLACE_WITH" not in generated.stdout
    else:
        assert not generated.stdout
print("OK · public visibility guards, standard runners, default branches, immutable pins and invalid input")

sources = {
    Path(p)
    for p in (
        "src/Shared.php",
        "backend/src/Shared.php",
        "api/src/module/src/Extra.php",
        "vendor/src/External.php",
        "web/node_modules/src/Library.php",
        "web/src/Page.tsx",
    )
}
selected = advisory.select(sources, "maintainability")
assert "maintainability" in plan.detect({Path("app/src/Input.php")}, "example/project", "a" * 40)["stages"]
assert advisory.php_components({name: "oid" for name in selected}) == {
    Path("."): {"src/Shared.php": "oid"},
    Path("backend"): {"src/Shared.php": "oid"},
    Path("api"): {"src/module/src/Extra.php": "oid"},
}
assert not advisory.select([Path("src.php"), Path("ci/src/Generated.php")], "maintainability")
try:
    advisory.php_components({f"app{i}/src/Test.php": "oid" for i in range(33)})
except advisory.Incomplete:
    pass
else:
    raise AssertionError("PHP component limit")
print("OK · independent PHP source roots, nested paths, exclusions and component limits")
