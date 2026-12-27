"""Offline regression checks for the pilot. Only synthetic data in temporary folders."""

import importlib.util
import json
import os
import subprocess as sp
import tempfile
from pathlib import Path
from unittest.mock import patch

source = Path(__file__).resolve().parents[1] / "ci/quality/checks.py"
spec = importlib.util.spec_from_file_location("checks", source)
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


def result(code, data):
    return sp.CompletedProcess([], code, json.dumps(data), "")


def expect(status):
    assert [r[1] for r in c.rows] == status, c.rows
    c.rows.clear()


def check_exercise_key():
    repo = "Haykes/Calculator-test"
    added = "27dc2d820d72cc6c7ce4600fffa2bd24bf1979e7"
    removed = "757ccd1a6fc664a4ad11ad3f5b9ef376a1db3c57"
    assert c.EXERCISE_REMOVALS[repo, added, ".env.dev", 3] == removed
    finding = dict(
        Commit=added,
        File=".env.dev",
        RuleID="generic-api-key",
        StartLine=3,
        EndLine=3,
        Fingerprint=f"{added}:.env.dev:generic-api-key:3",
    )

    def scan(
        items, statuses, repository=repo, ancestor=True, base="", folder=None, code=42, event="pull_request"
    ):
        def fake(cmd, **kwargs):
            if cmd[0] == "git":
                if cmd[1:3] == ["merge-base", "--is-ancestor"] and cmd[3] in c.EXERCISE_REMOVALS.values():
                    assert cmd[4:] == ["HEAD"]
                    return result(int(not ancestor), {})
                return result(0, {})
            assert "--redact=100" in cmd and "--ignore-gitleaks-allow" in cmd
            Path(cmd[cmd.index("--report-path") + 1]).write_text(json.dumps(items))
            return result(code, {})

        with (
            patch.dict(os.environ, GITHUB_REPOSITORY=repository, BASE_SHA=base, GITHUB_EVENT_NAME=event),
            patch.object(c, "run", side_effect=fake),
            patch.object(c, "binary", return_value="fixture"),
        ):
            assert c.phase("Gitleaks", c.leaks, folder) == (not any(s in c.BAD for s in statuses))
        expect(statuses)

    scan([finding], ["Warning", "OK"])
    scan([finding], ["Failed"], repository="example/other")
    scan([finding], ["Failed"], ancestor=False)
    scan([finding], ["Failed"], base="a" * 40)
    scan([finding], ["Warning", "OK"], base="a" * 40, event="workflow_dispatch")
    scan([finding], ["Failed"], folder=Path("build"))
    scan([finding, finding], ["Warning", "Failed"])
    assert len(c.EXERCISE_REMOVALS) == 7
    push = []
    for (owner, sha, path, number), removal in c.EXERCISE_REMOVALS.items():
        assert len(sha) == len(removal) == 40 and sha != removal
        item = dict(
            finding,
            Commit=sha,
            File=path,
            StartLine=number,
            EndLine=number,
            Fingerprint=f"{sha}:{path}:generic-api-key:{number}",
        )
        scan([item], ["Warning", "OK"], repository=owner)
        scan([item], ["Failed"], repository=owner, ancestor=False)
        scan([item], ["Failed"], repository="other/project")
        scan([item], ["Failed"], repository=owner, folder=Path("build"))
        scan([item], ["Failed"], repository=owner, base="a" * 40)
        new_commit = "e" * 40
        repeated = dict(item, Commit=new_commit, Fingerprint=f"{new_commit}:{path}:generic-api-key:{number}")
        scan([repeated], ["Failed"], repository=owner)
        if owner == "Haykes/PWA_handball":
            push.append(item)
    assert len(push) == 4
    scan(push, ["Warning"] * 4 + ["OK"], repository="Haykes/PWA_handball")
    scan(push + [push[0]], ["Warning"] * 4 + ["Failed"], repository="Haykes/PWA_handball")
    for field, value in (
        ("Commit", "b" * 40),
        ("File", "sub/.env.dev"),
        ("RuleID", "other"),
        ("StartLine", 2),
        ("EndLine", 4),
        ("Fingerprint", None),
    ):
        scan([dict(finding, **{field: value})], ["Failed"])
    scan([dict(finding, Commit="c" * 40)] * 51 + [finding], ["Warning"] + ["Failed"] * 50)
    scan([finding], ["Infrastructure"], code=0)
    scan([], ["Infrastructure"])
    scan([], ["OK"], code=0)
    print(
        "OK · Gitleaks review, scope, ancestry, mismatched fields, duplicates, mixed results and invalid reports"
    )


def check_coverage():
    report = Path("clover.xml")
    c.files = [Path("src/A.php"), Path("src/B.php"), Path("tests/A.php")]

    def metrics(covered, lines):
        return f'<metrics coveredstatements="{covered}" statements="{lines}"/>'

    first = '<file name="src/A.php">' + metrics(3, 5) + "</file>"
    second = '<file name="src/B.php">' + metrics(4, 5) + "</file>"

    def write(files, stats):
        report.write_text(
            "<coverage><project><package>" + files + "</package>" + stats + "</project></coverage>"
        )
        c.coverage(report, Path("."))

    c.coverage(report, Path("."))
    expect(["Incomplete"])
    write(first + second, metrics(7, 10))
    assert "70.0%" in c.rows[0][3]
    expect(["Advisory"])
    for files, totals in (
        (first, metrics(3, 5)),
        (first + first, metrics(6, 10)),
        (first + second, metrics(8, 10)),
        (first + second, metrics(11, 10)),
    ):
        write(files, totals)
        expect(["Incomplete"])
    print("OK · Clover totals, missing files, duplicate files, inconsistent coverage")


def check_phpstan():
    path = Path("src/A.php")
    path.parent.mkdir()
    original = "a\nb\nc\nd\ne\n"
    path.write_text(original)
    c.git("init", "-b", "synthetic")
    c.git("add", "src/A.php")
    c.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
    head = c.git("rev-parse", "HEAD").strip()
    c.previous({"base": head})
    c.rows.clear()
    project = {"known_phpstan": [{"path": str(path), "line": 3, "rules": ["return.type"]}]}

    def check(text, line, rules, statuses):
        path.write_text(text)
        known = c.known_diagnostics(project, head)
        data = {"files": {str(path): {"messages": [{"line": line, "identifier": rule} for rule in rules]}}}
        with patch.object(c, "run", return_value=result(1, data)):
            c.static("PHPStan", [], Path("."), known)
        expect(statuses)

    check(original, 3, ["return.type", "new.rule"], ["Warning", "Failed"])
    check("extra\n" + original, 4, ["return.type"], ["Warning"])
    check(original, 3, ["return.type", "return.type"], ["Warning", "Failed"])
    check(original.replace("c", "changed"), 3, ["return.type"], ["Failed"])
    check(original + original, 3, ["return.type"], ["Failed"])
    check(original, 4, ["return.type"], ["Failed"])
    print("OK · PHPStan known issue, shifted line, changed context, ambiguous match, new rule and duplicates")


def check_unit():
    fixtures = [
        ('<testsuite tests="1"><testcase/></testsuite>', 0, "OK"),
        ('<testsuite tests="0"/>', 0, "Failed"),
        ('<testsuite tests="1"><testcase><skipped/></testcase></testsuite>', 0, "Failed"),
        ('<testsuite tests="2"><testcase/></testsuite>', 0, "Infrastructure"),
        ('<testsuite tests="1" failures="1"><testcase/></testsuite>', 0, "Infrastructure"),
        ('<testsuite tests="1"><testcase/></testsuite>', 1, "Failed"),
        ('<testsuite tests="1"><testcase><failure/></testcase></testsuite>', 0, "Failed"),
    ]
    for xml, code, status in fixtures:

        def fake(cmd, *args, xml=xml, code=code):
            Path(cmd[-1]).write_text(xml)
            return result(code, {})

        with patch.object(c, "run", side_effect=fake):
            c.unit("PHPUnit", [], Path("."), Path("unit.xml"))
        assert c.rows[-1][1] == status
        c.rows.clear()
    print("OK · JUnit empty, skipped, partial, inconsistent totals, failing runner and failed assertion")


def check_browser():
    for values, code, error, status in [
        ((8, 0, 0, 0), 0, False, "OK"),
        ((0, 0, 0, 0), 0, False, "Failed"),
        ((8, 0, 0, 0), 0, True, "Failed"),
        ((8, 0, 0, 0), 1, False, "Failed"),
        ((7, 1, 0, 0), 0, False, "Failed"),
        ((7, 0, 1, 0), 0, False, "Warning"),
        ((6, 0, 0, 2), 0, False, "Warning"),
        ((0, 0, 8, 0), 0, False, "Failed"),
    ]:
        stats = dict(zip(["expected", "unexpected", "skipped", "flaky"], values, strict=True))
        proc = result(code, {"stats": stats, "errors": ["private"] if error else []})
        c.browser_result(proc, Path("tests"))
        assert "private" not in str(c.rows)
        expect([status])
    print("OK · Playwright empty, skipped, flaky, setup errors, nonzero exit and unexpected outcomes")
    error = {
        "location": {"file": "e2e/api.spec.js", "line": 7},
        "message": "Expected: 200\nReceived: 404\nprivate response",
    }
    case = {"status": "unexpected", "results": [{"error": error}]}
    report = {"suites": [{"suites": [{"specs": [{"tests": [case, case]}]}]}]}
    assert c.browser_errors(report) == "e2e/api.spec.js L7 expected 200, received 404"
    error["location"]["file"] = "../outside.spec.js"
    assert not c.browser_errors(report)


def check_docker():
    issue = {"code": "DL3001", "line": 2, "level": "warning"}
    data = [issue] * 30 + [dict(issue, level="error")]
    with (
        patch.object(c, "run", return_value=result(1, data)),
        patch.object(c, "binary", return_value="fixture"),
    ):
        c.docker(Path("Dockerfile"))
    assert c.rows[0][1] == "Failed"
    c.rows.clear()
    c.perform("docker", {"docker": ["compose.override.yml"]})
    expect(["Failed"])
    print("OK · Hadolint errors after 30 warnings and orphaned Compose overrides")
    dockerfile = Path("docker/php/Dockerfile")
    dockerfile.parent.mkdir(parents=True)
    dockerfile.write_text("FROM php\nCOPY ./ /app/\n")
    root = Path(".dockerignore")
    root.write_text(".git\n.env\n.env.*\n")
    specific = dockerfile.with_name("Dockerfile.dockerignore")
    build = {"context": "./", "dockerfile": "./docker/php/Dockerfile"}
    compose = {"services": {"app": {"build": build}}}
    Path("compose.override.yml").touch()
    with patch.object(c, "run", return_value=result(0, compose)):
        c.docker(Path("compose.yml"))
        assert c.rows[-1][2] == ".dockerignore L1"
        expect(["OK", "OK", "OK"])
    for content in ("# .git\n# .env*\n", ".git\n.env\n", ".git\n.env.*\n.env\n!.env.prod\n"):
        specific.write_text(content)
        c.review_context(build, Path("."))
        assert c.rows[0][2] == "docker/php/Dockerfile L2"
        expect(["Warning"])
    specific.write_text("/.git/\n.env*\n")
    root.write_text("# missing rules")
    c.review_context(build, Path("."))
    expect(["OK"])
    c.review_context({"context": "../unsafe"}, Path("."))
    expect(["Warning"])
    print("OK · root context, Dockerfile-specific precedence, comments, exceptions, external context")


def check_eslint():
    project = Path("client")
    (project / "src").mkdir(parents=True)
    (project / ".eslintrc.cjs").touch()
    source = project / "src/App.jsx"
    source.touch()
    c.files = [source, Path("other/src/index.ts"), project / "node_modules/sample.js"]

    def report(messages):
        return [{"filePath": str(source.resolve()), "messages": messages}]

    with patch.object(c, "run", return_value=result(0, report([]))) as runner:
        c.eslint(project)
        assert runner.call_args.args[0][-2:] == ["--ext", ".jsx"]
        expect(["OK"])
    (project / "eslint.config.mjs").touch()
    warning = {"severity": 1, "line": 3, "ruleId": "no-unused-vars", "message": "untrusted"}
    error = {"severity": 2, "line": 4, "ruleId": "no-undef"}
    with patch.object(c, "run", return_value=result(1, report([warning] * 55 + [error]))) as runner:
        c.eslint(project)
        assert "--ext" not in runner.call_args.args[0]
        assert c.rows[0][1:3] == ("Failed", "client/src/App.jsx L4")
        assert "untrusted" not in str(c.rows)
        c.rows.clear()
    for code, data in [(0, []), (1, report([])), (0, report([error]))]:
        with patch.object(c, "run", return_value=result(code, data)):
            c.phase("ESLint", c.eslint, project)
            expect(["Infrastructure"])
    print("OK · ESLint legacy JSX, flat config, error priority, output filtering and missing files")


def check_next_keys():
    project = Path("next-site")
    package = project / "node_modules/next"
    package.mkdir(parents=True)
    (project / "package.json").write_text(json.dumps({"scripts": {"build": "next build"}}))
    (package / "package.json").write_text(json.dumps({"version": "15.5.31"}))
    folder = project / ".next"
    expected = c.seed_next_build(project)
    assert expected and c.seed_next_build(project) == {}
    preview = expected["prerender-manifest.json"]
    manifest = folder / "prerender-manifest.json"
    manifest.write_text(json.dumps({"preview": preview}, indent=2))
    for name, line, left, right in (
        ("cache/.rscinfo", 1, 3, 64),
        ("cache/.previewinfo", 1, 54, 142),
        ("cache/.previewinfo", 1, 145, 236),
        ("prerender-manifest.json", 4, 7, 96),
        ("prerender-manifest.json", 5, 7, 99),
    ):
        entry = dict(
            RuleID="generic-api-key",
            File=str(folder / name),
            StartLine=line,
            EndLine=line,
            StartColumn=left,
            EndColumn=right,
        )
        assert c.test_key_match(entry, folder, expected), name
        assert not c.test_key_match(entry, folder, {})
        assert not c.test_key_match(entry | {"RuleID": "github-pat"}, folder, expected)
        assert not c.test_key_match(entry | {"StartColumn": 1000}, folder, expected)
        assert not c.test_key_match(entry | {"File": str(folder / "static" / name)}, folder, expected)
    manifest.write_text(manifest.read_text().replace(preview["previewModeEncryptionKey"], "0" * 64))
    assert not c.test_key_match(entry, folder, expected)
    print("OK · ephemeral Next.js test keys, exact matches, substituted values and client leaks")


def check_composer_policy():
    project = Path("plugins")
    project.mkdir()
    (project / "composer.lock").write_text("{}")
    for plugins, accepted in ((False, True), (True, False), ({"symfony/flex": True}, True),
                              ({"third/party": False}, True), ({"third/party": True}, False)):
        (project / "composer.json").write_text(json.dumps({"config": {"allow-plugins": plugins}}))
        with patch.object(c, "phase", return_value=True) as phase:
            c.php({}, project, "composer", "")
            if not accepted:
                expect(["Failed"])
                phase.assert_not_called()
                continue
            install = phase.call_args_list[1].args[3]
            assert ("--no-plugins" in install) == (plugins is False)
            assert "--no-scripts" in install
    print("OK · Composer opt-out and plugin allowlist")


with tempfile.TemporaryDirectory() as work:
    c.ROOT = c.temp = Path(work)
    os.chdir(work)
    check_exercise_key()
    check_phpstan()
    check_coverage()
    check_unit()
    check_browser()
    check_docker()
    check_eslint()
    check_next_keys()
    check_composer_policy()
