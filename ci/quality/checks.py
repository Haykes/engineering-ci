"""Quality and security checks for an ephemeral GitHub-hosted runner."""

import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
import time
import urllib.request
from collections import Counter
from pathlib import Path
from xml.etree import ElementTree as ET

# Only import helpers from the pinned policy checkout, even with Python isolated mode.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan

TOOLS = {
    "gitleaks": [
        "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
        "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    ],
    "actionlint": [
        "https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz",
        "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
    ],
    "hadolint": [
        "https://github.com/hadolint/hadolint/releases/download/v2.17.0/hadolint-linux-x86_64",
        "f6b18723466c74b16396a3d9a7018a7822592978a7246ddb6f4e2de1357706b3",
    ],
    "osv-scanner": [
        "https://github.com/google/osv-scanner/releases/download/v2.8.1/osv-scanner_linux_amd64",
        "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
    ],
}
TOOLS.update(
    {
        "phpcodearcheology.phar": [
            "https://github.com/PhpCodeArcheology/PhpCodeArcheology/releases/download/v2.11.2/phpcodearcheology.phar",
            "512dd840aae39ec568e7d14ab058beda6290d04d72d26a8a7913015d88188a7e",
        ],
        "biome": [
            "https://github.com/biomejs/biome/releases/download/%40biomejs/biome%402.6.12/biome-linux-x64",
            "d28f1c467655b1e1dd0a90e3459d6f954c50a9e9f463838042fd82ddb2dee400",
        ],
        "jscpd": [
            "https://github.com/kucherenko/jscpd/releases/download/v5.4.4/jscpd-linux-x64-gnu.tar.gz",
            "14c45e3a679b358548d7c27b2c495bb24cd11bd2619b65cbe4dacffca9655941",
        ],
    }
)
ADVISORY = {"maintainability": "PhpCodeArcheology", "web": "Biome", "duplicates": "jscpd"}
ROOT = Path.cwd()
BAD = {"Failed", "Unavailable", "Infrastructure"}
rows = []
temp = None
files = []
baseline = set()
changes = set()
tools = {}
env = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "ACTIONS_", "RUNNER_"))}
env.update(
    CI="true",
    APP_ENV="test",
    APP_DEBUG="1",
    APP_SECRET="ephemeral-test-only",
    DATABASE_URL="sqlite:///:memory:",
    KERNEL_CLASS="App\\Kernel",
    MAILER_DSN="null://null",
    MESSENGER_TRANSPORT_DSN="in-memory://",
    NEXT_TELEMETRY_DISABLED="1",
    FLUTTER_SUPPRESS_ANALYTICS="true",
    npm_config_audit="false",
    npm_config_fund="false",
    GOMAXPROCS="2",
)


def safe_path(raw):
    path = str(raw).removeprefix(str(ROOT) + "/")
    # Next.js uses literal brackets for dynamic routes. These paths are passed
    # as data, never interpolated into shell commands or expanded as globs.
    if (
        len(path) > 180
        or not re.fullmatch(r"[\w .()/@+\[\]-]+", path)
        or Path(path).is_absolute()
        or ".." in Path(path).parts
    ):
        return ""
    return path


def record(tool, status, message, path="", line=1):
    if any(len(s) > 400 or re.search(r"[\x00-\x1f\x7f]|::|##\[", s) for s in (tool, message)):
        raise ValueError("unsafe report field")
    path = safe_path(path)
    line = int(line or 1)
    where = f"{path} L{line}" if path else "—"
    rows.append((tool, status, where, message))
    return status not in BAD


def run(cmd, cwd=None, timeout=180):

    return sp.run(
        cmd,
        cwd=cwd or ROOT,
        env=env,
        stdin=sp.DEVNULL,
        stdout=sp.PIPE,
        stderr=sp.PIPE,
        timeout=timeout,
        text=True,
        errors="replace",
    )


def phase(name, fn, *args):
    try:
        return fn(*args)
    except FileNotFoundError:
        return record(name, "Unavailable", "Required executable or file missing. Check the version and path.")
    except sp.TimeoutExpired:
        return record(name, "Infrastructure", "Timed out. Check the runtime and any external dependencies.")
    except Exception as exc:
        return record(
            name,
            "Infrastructure",
            "Check incomplete (" + type(exc).__name__ + "). Check the configuration and report format.",
        )


def binary(name):
    if name in tools:
        return tools[name]
    url, digest = TOOLS[name]
    dest = temp / name
    archive = temp / (name + ".download")
    with urllib.request.urlopen(url, timeout=45) as r, archive.open("xb") as f:
        shutil.copyfileobj(r, f)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise ValueError("SHA-256")
    if url.endswith(".tar.gz"):
        with tarfile.open(archive) as t, dest.open("xb") as f:
            shutil.copyfileobj(t.extractfile(name), f)
    else:
        archive.rename(dest)
    dest.chmod(0o700)
    tools[name] = str(dest)
    return str(dest)


def git(*args):
    result = run(["git", *args])
    if result.returncode:
        raise RuntimeError("git")
    return result.stdout


def previous(cfg):
    global files, baseline, changes
    files = [Path(s) for s in git("ls-files", "-z").split("\0") if s]
    if not files:
        raise ValueError("empty repository")
    for p in files:
        if p.is_symlink() or not p.resolve().is_relative_to(ROOT):
            raise ValueError("link")
    sha = cfg["base"]
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("SHA")
    baseline = set(git("ls-tree", "-r", "--name-only", "-z", sha).split("\0"))
    changes = set(git("diff", "--name-only", "-z", sha, "HEAD").split("\0"))
    return record(
        "Baseline",
        "OK",
        f"{len(files)} tracked files, {len(changes) - int('' in changes)} changed since {sha[:12]}.",
    )


# The owner reviewed these historical exercise findings. No source or build exclusions.
# (repository, original commit, path, line) -> commit removing the hardcoded value.
EXERCISE_REMOVALS = {
    (
        "Haykes/PWA_handball",
        "209b7898af0e0bc6ed65edcbe4506dfea6a59338",
        "frontend/src/index.tsx",
        24,
    ): "7be2e2455db1cffa6884723ace3c508fb7a3783d",
    (
        "Haykes/PWA_handball",
        "db4a50b65ad32f6d990c562ef0d0dd5c42117ea0",
        "frontend/src/App.tsx",
        24,
    ): "7be2e2455db1cffa6884723ace3c508fb7a3783d",
    (
        "Haykes/PWA_handball",
        "c2eea5cdda51e7f38c5befb673d942baac401f94",
        "backend/src/web-push.ts",
        3,
    ): "7be2e2455db1cffa6884723ace3c508fb7a3783d",
    (
        "Haykes/PWA_handball",
        "c2eea5cdda51e7f38c5befb673d942baac401f94",
        "backend/src/web-push.ts",
        4,
    ): "7be2e2455db1cffa6884723ace3c508fb7a3783d",
    (
        "Haykes/workshop2024",
        "15a20b25e6c1aeefcf5d4a5ad790329c9a60cc32",
        "workshop2024/.env",
        19,
    ): "507e48caffc5b3b59fc0cdc37c36d05d023efd19",
    (
        "Haykes/Workshop_2023",
        "ca000a6a830fa37e417a93569686e1395389fd7d",
        "Symfony/.env",
        19,
    ): "a1494235df6922dd720171e67b607bf8e17fb774",
    (
        "Haykes/Calculator-test",
        "27dc2d820d72cc6c7ce4600fffa2bd24bf1979e7",
        ".env.dev",
        3,
    ): "757ccd1a6fc664a4ad11ad3f5b9ef376a1db3c57",
}


def reviewed_exercise_key(item):
    """Return a removal revision only for a precise, historical Gitleaks finding."""
    commit = item.get("Commit")
    path = item.get("File")
    line = item.get("StartLine")
    if (
        item.get("RuleID") != "generic-api-key"
        or type(line) is not int
        or line != item.get("EndLine")
        or item.get("Fingerprint") != f"{commit}:{path}:generic-api-key:{line}"
    ):
        return None
    removed = EXERCISE_REMOVALS.get((os.getenv("GITHUB_REPOSITORY"), commit, path, line))
    if removed and run(["git", "merge-base", "--is-ancestor", removed, "HEAD"]).returncode == 0:
        return removed
    return None


def seed_next_build(directory):
    """Use disposable test keys only for fresh Next 15.5 builds on hosted CI."""
    cache = directory / ".next" / "cache"
    if cache.parent.exists() or cache.parent.is_symlink() or env.get("NEXT_SERVER_ACTIONS_ENCRYPTION_KEY"):
        return {}
    package = plan.load_manifest(directory / "package.json")
    if package.get("scripts", {}).get("build") != "next build":
        return {}
    next_package = directory / "node_modules/next/package.json"
    if not next_package.is_file() or not re.fullmatch(
        r"15\.5\.\d+", plan.load_manifest(next_package)["version"]
    ):
        return {}
    cache.mkdir(parents=True, mode=0o700)
    expiry = int(time.time() * 1000) + 3600000
    preview = {
        "previewModeId": secrets.token_hex(16),
        "previewModeSigningKey": secrets.token_hex(32),
        "previewModeEncryptionKey": secrets.token_hex(32),
    }
    server = {
        "encryption.key": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "encryption.expire_at": expiry,
    }
    config = {".previewinfo": {**preview, "expireAt": expiry}, ".rscinfo": server}
    for name, value in config.items():
        with (cache / name).open("x") as stream:
            json.dump(value, stream, separators=(",", ":"))
    return {
        "cache/.previewinfo": preview,
        "cache/.rscinfo": {"encryption.key": server["encryption.key"]},
        "prerender-manifest.json": preview,
    }


def test_key_match(item, directory, expected):
    """Match the exact key/value at the scanner's byte offsets. Never trust a filename alone."""
    if not expected or item.get("RuleID") != "generic-api-key" or item["StartLine"] != item["EndLine"]:
        return False
    path = Path(item["File"])
    if (
        not path.is_relative_to(directory)
        or path.is_symlink()
        or not path.resolve().is_relative_to(directory.resolve())
    ):
        return False
    fields = expected.get(path.relative_to(directory).as_posix())
    if not fields or path.stat().st_size > 4_000_000:
        return False
    lines = path.read_bytes().splitlines()
    line = item["StartLine"]
    if not 1 <= line <= len(lines) or item["StartColumn"] < 1:
        return False
    raw = lines[line - 1]
    for field, value in fields.items():
        for space in ("", " "):
            token = f'"{field}":{space}"{value}"'.encode()
            start = raw.find(token)
            # Gitleaks 8.30.1 counts the delimiter differently on indented JSON.
            if (
                start >= 0
                and item["StartColumn"] in (start + 2, start + 3)
                and item["EndColumn"] in (start + len(token), start + len(token) + 1)
            ):
                return True
    return False


def leaks(folder=None, expected=None):
    scan = "Gitleaks" if folder is None else "Gitleaks build"
    report = temp / "leaks.json"
    cfg = temp / "gitleaks.toml"
    cfg.write_text("[extend]\nuseDefault = true\n")
    cmd = [
        binary("gitleaks"),
        "git" if folder is None else "dir",
        "--config",
        str(cfg),
        "--ignore-gitleaks-allow",
        "--gitleaks-ignore-path",
        str(temp),
        "--no-banner",
        "--redact=100",
        "--report-path",
        str(report),
        "--report-format",
        "json",
        "--exit-code=42",
    ]
    scope = "build output"
    opts = None
    if folder is None:
        before = os.getenv("BASE_SHA", "")
        valid = re.fullmatch("[0-9a-f]{40}", before) and before != "0" * 40
        if valid and not run(["git", "merge-base", "--is-ancestor", before, "HEAD"]).returncode:
            scope = "new commits"
            opts = before + "..HEAD"
        else:
            scope = "available Git history"
            opts = "--all"

        # A push following the initial installation scans just the incoming commits.
        # The installation PR and manual runs always include the available history.
        if (
            os.getenv("GITHUB_EVENT_NAME") == "workflow_dispatch"
            or not valid
            or run(["git", "cat-file", "-e", before + ":.github/workflows/quality.yml"]).returncode
        ):
            scope, opts = "available Git history", "--all"
        cmd.append("--log-opts=" + opts)
    result = run(cmd + [str(folder or ROOT)], timeout=360)
    if result.returncode not in (0, 42) or re.search(r"\b(ERR|FTL|fatal)\b", result.stderr):
        raise RuntimeError("gitleaks")
    items = json.loads(report.read_text())
    report.unlink()
    if not isinstance(items, list) or bool(items) != (result.returncode == 42):
        raise ValueError("report")
    if folder is not None and expected:
        remaining = [entry for entry in items if not test_key_match(entry, folder, expected)]
        if len(remaining) != len(items):
            record(
                scan,
                "Advisory",
                f"{len(items) - len(remaining)} exact CI-generated Next.js key matches. Server-only test build.",
            )
        items = remaining
    if opts == "--all":
        remaining = []
        reviewed = set()
        for item in items:
            removed = reviewed_exercise_key(item)
            if removed and item["Fingerprint"] not in reviewed:
                reviewed.add(item["Fingerprint"])
                record(
                    scan,
                    "Warning",
                    f"Reviewed exercise finding from {item['Commit'][:8]}, removed in {removed[:8]}. "
                    "This historical match alone is accepted. Do not reuse the value.",
                    item["File"],
                    item["StartLine"],
                )
            else:
                remaining.append(item)
        items = remaining
    for item in items[:50]:
        rule = item["RuleID"]
        if not re.fullmatch("[a-z0-9-]{1,60}", rule):
            rule = "secret"
        record(
            scan,
            "Failed",
            f"Potential secret ({rule}). If genuine, revoke and rotate it, then remove it from source.",
            item["File"],
            item["StartLine"],
        )
    if items:
        print(f"  Scope  ·  {scope}  ·  {len(items)} flagged  ·  values redacted")
        return False
    return record(scan, "OK", "No unreviewed findings in " + scope + ".")


def security():
    initial = len(rows)
    for p in files:
        raw = str(p)
        first = "existing" if raw in baseline and raw not in changes else "new or modified"
        risk = bool(
            re.fullmatch(
                r"\.env(?:\..*)?\.local(?:\.php)?|\.env\.production|id_(rsa|ed25519)|.*\.(pfx|p12|key)", p.name
            )
        )
        backup = p.suffix.lower() in (".bak", ".old", ".sql", ".backup")
        public = any(s in ("public", "www", "dist", "build", "web") for s in p.parts[:-1])
        if risk or (public and (backup or p.name.startswith(".env"))):
            record(
                "Sensitive file",
                "Failed",
                f"High risk ({first}). Remove the file from Git or the public web root.",
                p,
            )
        elif backup:
            record(
                "Backup",
                "Warning",
                f"Backup file ({first}). Review its contents and exclude backups from release packages.",
                p,
            )
        if p.name in (".env", ".env.prod", ".env.production") or p.suffix in (
            ".js",
            ".jsx",
            ".tsx",
            ".ts",
            ".yml",
            ".yaml",
            ".ini",
        ):
            if not p.is_file() or p.stat().st_size > 1000000:
                continue
            for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                if re.search(
                    r"(?:VITE_|REACT_APP_|NEXT_PUBLIC_)\w*(PASSWORD|PRIVATE_KEY|SECRET|ACCESS_TOKEN)",
                    line,
                    re.I,
                ):
                    record(
                        "Frontend",
                        "Failed",
                        "Potential secret exposed to the browser. Keep this value on the server.",
                        p,
                        n,
                    )
                if re.search(r"^\s*APP_DEBUG\s*[:=]\s*['\"]?(1|true)", line, re.I) and "prod" in raw:
                    record("Production", "Failed", "Disable debug mode in production.", p, n)
                if raw.startswith(".github/workflows/") and re.search(
                    r"^\s*(permissions:\s*write-all|pull_request_target:)", line
                ):
                    record(
                        "Permissions", "Failed", "Reduce permissions and isolate untrusted contributions.", p, n
                    )
    for p in [f for f in files if f.name == "composer.json" and "vendor" not in f.parts]:
        if not (p.parent / "symfony.lock").exists():
            continue
        for key in (".env.local", ".env.prod.local", ".env.local.php"):
            if run(["git", "check-ignore", "-q", "--no-index", str(p.parent / key)]).returncode:
                record(
                    "Git", "Warning", "Add local environment overrides to .gitignore.", p.parent / ".gitignore"
                )
                break
    if len(rows) == initial:
        record("Configuration", "OK", "No issues found by local configuration checks.")


def osv(lock):

    proc = run(
        [
            binary("osv-scanner"),
            "scan",
            "source",
            "--offline",
            "--download-offline-databases",
            "--no-resolve",
            "--format=json",
            "--lockfile",
            str(ROOT / lock),
        ],
        temp,
        360,
    )
    if proc.returncode not in (0, 1):
        raise RuntimeError("OSV")
    data = json.loads(proc.stdout)
    alerts = {}
    for result in data["results"]:
        for pkg in result.get("packages", []):
            for vuln in pkg.get("vulnerabilities", []):
                key = vuln["id"]
                if not re.fullmatch(r"(?:GHSA|CVE|OSV|PYSEC|MAL|GO|RUSTSEC|GSD)-[a-zA-Z0-9-]+", key):
                    key = "OSV advisory"
                severity = (vuln.get("database_specific") or {}).get("severity", "").upper()
                alerts[key] = severity in {"CRITICAL", "HIGH", "IMPORTANT"} or key.startswith("MAL-")
            for group in pkg.get("groups", []):
                if float(group.get("max_severity") or 0) >= 7:
                    for key in group.get("ids", []):
                        if key in alerts:
                            alerts[key] = True
    if bool(alerts) != (proc.returncode == 1):
        raise ValueError("OSV")
    for key, high in sorted(alerts.items(), key=lambda pair: not pair[1])[:40]:
        level = "high or critical" if high else "needs review"
        record(
            "OSV",
            "Failed" if high else "Warning",
            f"{key} · {level}. Review the advisory and update the lockfile.",
            lock,
        )
    if not alerts:
        record("OSV", "OK", "No known vulnerabilities found in this lockfile.", lock)


def infra(cfg):
    acts = [str(p) for p in files if str(p).startswith(".github/workflows/") and p.suffix in (".yaml", ".yml")]
    proc = run([binary("actionlint"), "-format", "{{json .}}", *acts])
    if proc.returncode:
        issues = json.loads(proc.stdout)
        if not issues:
            raise RuntimeError("actionlint")
        for issue in issues[:30]:
            record(
                "actionlint",
                "Failed",
                "Invalid workflow. Check the expression context, YAML and shell commands.",
                issue["filepath"],
                issue["line"],
            )
    else:
        record("actionlint", "OK", f"Workflows checked: {len(acts)}.")


def review_context(build, folder):
    """Check broad copies against the ignore file for this Compose build context."""
    if isinstance(build, str):
        build = {"context": build}
    root = (folder / build.get("context", ".")).resolve()
    dockerfile = (root / build.get("dockerfile", "Dockerfile")).resolve()
    if not root.is_relative_to(ROOT) or not dockerfile.is_relative_to(ROOT) or not dockerfile.is_file():
        return record("Docker image", "Warning", "Build inputs could not be verified in this checkout.")
    copy = re.search(r"(?mi)^[ \t]*(?:COPY|ADD)\s+(\./?|[*])\s", dockerfile.read_text(errors="replace"))
    if not copy:
        return
    line = copy.string.count("\n", 0, copy.start()) + 1
    specific = dockerfile.with_name(dockerfile.name + ".dockerignore")
    ignore = specific if specific.is_file() else root / ".dockerignore"
    if not ignore.is_file() or not ignore.resolve().is_relative_to(ROOT):
        return record(
            "Docker image",
            "Warning",
            "Broad copy without a verified ignore file. Check the build context.",
            dockerfile,
            line,
        )
    # Verify explicit exclusions only. Do not treat comments or negations as exclusions.
    patterns = [
        p.strip().strip("/") for p in ignore.read_text().splitlines() if p.strip() and not p.startswith("#")
    ]
    if (
        ".git" not in patterns
        or not (".env*" in patterns or {".env", ".env.*"}.issubset(patterns))
        or any(p.startswith("!") for p in patterns)
    ):
        return record(
            "Docker image",
            "Warning",
            "Check exclusions for .git and local environment files, including any exceptions.",
            dockerfile,
            line,
        )
    return record(
        "Docker image",
        "OK",
        "Found explicit .git and environment file exclusions for this build context.",
        ignore,
    )


def docker(p):
    if p.name == "Dockerfile":
        output = run([binary("hadolint"), "--format", "json", str(p)])
        if output.returncode not in (0, 1):
            raise RuntimeError("hadolint")
        entries = json.loads(output.stdout)
        if output.returncode and not entries:
            raise RuntimeError("hadolint")
        for x in sorted(entries, key=lambda item: item["level"] != "error")[:30]:
            code = x["code"] if re.fullmatch(r"(DL|SC)\d+", x["code"]) else "Dockerfile"
            record(
                "Hadolint",
                "Failed" if x["level"] == "error" else "Warning",
                code
                + " · "
                + {
                    "DL3018": "Pin the package version in apk add.",
                    "DL3059": "Combine related RUN instructions where practical.",
                    "SC2086": "Quote the expansion to avoid word splitting.",
                    "SC2046": "Quote the command substitution to avoid word splitting.",
                    "DL3068": "Review the Dockerfile instruction against the Hadolint rule.",
                }.get(code, "Review the Dockerfile instruction against the Hadolint rule."),
                p,
                x["line"],
            )
        if not entries:
            record("Hadolint", "OK", "Dockerfile passed.", p)
        if len(entries) > 30:
            record("Hadolint", "Warning", f"{len(entries)} findings. Showing 30 with errors first.", p)
    else:
        if ".override." in p.name:
            base = p.with_name(p.name.replace(".override.", "."))
            if not base.is_file() or not p.is_file():
                return record("Compose", "Failed", "Missing base or override configuration file.", p)
            return
        args = ["docker", "compose", "-f", str(p)]
        override = p.with_name(p.stem + ".override" + p.suffix)
        if override.exists():
            args += ["-f", str(override)]
        config = run(args + ["config", "--format", "json", "--no-interpolate", "--no-env-resolution"])
        if config.returncode:
            return record("Compose", "Failed", "Check the schema and service references.", p)
        services = json.loads(config.stdout)["services"]
        record("Compose", "OK", "Compose configuration is valid.", p)
        if override.is_file():
            record("Compose override", "OK", "Validated together with the base configuration.", override)
        for service in services.values():
            if service.get("build"):
                review_context(service["build"], p.parent)


def execute(name, cmd, cwd, path, fix, timeout=180):
    p = run(cmd, cwd, timeout)
    if p.returncode == 0:
        messages = {
            "Composer validate": "Manifest and lockfile are consistent.",
            "Composer install": "Locked PHP dependencies installed.",
            "Platform": "PHP version and extensions meet package requirements.",
            "lint:yaml": "YAML configuration is valid.",
            "lint:twig": "Twig templates are valid.",
            "lint:container": "Service container passed validation.",
            "Doctrine": "Entity mappings passed validation. Database schema sync was not checked.",
            "Chromium": "Browser installed for end-to-end testing.",
            "npm ci": "Locked Node dependencies installed.",
            "Compose": "Compose configuration is valid.",
        }
        return record(name, "OK", messages.get(name, "Command completed successfully."), path)
    if p.returncode in (126, 127) or p.returncode < 0:
        return record(name, "Unavailable", "Command missing, interrupted or not executable.", path)
    log = p.stdout + "\n" + p.stderr
    matches = re.findall(
        r"(?m)^[ \t]*([\w./@ -]+\.(?:tsx?|jsx?|php|twig|ya?ml))[( :](\d+)(?:,\d+\))?.*?\b(TS\d{4}|error)?", log
    )
    for f, n, _ in matches[:10]:
        target = cwd / f
        if target.is_file() and target.resolve().is_relative_to(ROOT):
            record(name, "Failed", fix, target, n)
    code = re.search(r"\bTS[0-9]{4}\b", log)
    if code:
        fix = code.group() + " · " + fix
    if name == "Doctrine":
        for file, line in re.findall(r"\b(src/[\w/]+\.php)(?: on line |:)(\d+)", log):
            target = cwd / file
            if target.is_file() and target.resolve().is_relative_to(ROOT):
                return record(
                    name, "Failed", "Check the entity signature against the locked dependencies.", target, line
                )
        return record(name, "Failed", fix + f" (exit code {p.returncode}).", path)
    line = re.search(r"(?:on line |at line |line |\.js:)(\d+)", log)
    return record(name, "Failed", fix + f" (exit code {p.returncode}).", path, line[1] if line else 1)


def lint_files(ext, cmd, name, fix):
    selected = [
        p
        for p in files
        if p.suffix.lower() in ext
        and not set(p.parts) & {"vendor", "node_modules", "Library", "dist", "build", "jquery-ui-1.13.0"}
        and not p.name.endswith(".min.js")
    ]
    if not selected:
        return record(name, "Not applicable", "No matching source files.")
    failed = 0
    for p in selected:
        r = run([*cmd, str(ROOT / p)], timeout=20)
        if r.returncode:
            line = re.search(r"(?:on line |line |\.js:)(\d+)", r.stdout + r.stderr)
            record(name, "Failed", fix, p, line[1] if line else 1)
            failed += 1
    if not failed:
        record(name, "OK", f"{len(selected)} files checked.")
    return failed == 0


def quality():
    issues = 0
    for p in files:
        if (
            p.suffix not in (".php", ".jsx", ".tsx", ".ts", ".js", ".dart")
            or p.name.endswith(".min.js")
            or set(p.parts) & {"vendor", "node_modules", "Library", "dist", "build"}
        ):
            continue
        if not p.is_file() or p.stat().st_size > 1000000:
            continue
        count = len(p.read_bytes().splitlines())
        if count > 500:
            state = "existing" if str(p) in baseline and str(p) not in changes else "new or modified"
            record(
                "File size",
                "Warning",
                f"{count} lines ({state}). Check whether this file has multiple responsibilities.",
                p,
            )
            issues += 1
    if not issues:
        record("File size", "OK", "No selected source file exceeds 500 lines.")


def unit(name, cmd, folder, source):
    report = temp / "junit.xml"
    if report.exists():
        report.unlink()
    r = run(cmd + [str(report)], folder, 300)
    if report.is_symlink() or not report.is_file():
        return record(
            name,
            "Infrastructure",
            "Missing JUnit report. Check the test command, bootstrap and dependencies.",
            source,
        )
    doc = ET.parse(report).getroot()
    cases = list(doc.iter("testcase"))
    if doc.tag not in ("testsuite", "testsuites") or any(
        int(suite.get("tests")) != len(list(suite.iter("testcase")))
        for suite in doc.iter()
        if suite.tag in ("testsuites", "testsuite") and "tests" in suite.attrib
    ):
        return record(name, "Infrastructure", "The JUnit report contains inconsistent test totals.", source)
    for suite in doc.iter():
        if suite.tag not in ("testsuite", "testsuites"):
            continue
        for label, tag in (("failures", "failure"), ("errors", "error"), ("skipped", "skipped")):
            if label in suite.attrib and int(suite.get(label)) != sum(
                c.find(tag) is not None for c in suite.iter("testcase")
            ):
                return record(
                    name, "Infrastructure", "The JUnit report contains inconsistent outcomes.", source
                )
    errors = [c for c in cases if c.find("failure") is not None or c.find("error") is not None]
    skipped = sum(c.find("skipped") is not None for c in cases)
    for case in errors[:20]:
        p = case.get("file") or str(source)
        record(
            name,
            "Failed",
            "Assertion or exception detected. Review the fixture and expected result.",
            p,
            case.get("line", "1"),
        )
    passed = len(cases) - len(errors) - skipped
    msg = f"{passed} passed, {len(errors)} failed, {skipped} skipped."
    if not cases or skipped == len(cases):
        return record(name, "Failed", "No required tests ran.", source)
    if r.returncode and not errors:
        return record(name, "Failed", msg + " The test runner also reported a failure.", source)
    return record(name, "Failed" if errors else ("Warning" if skipped else "OK"), msg, source)


def coverage(report, directory):
    """Report executable PHP lines only after verifying the Clover source inventory."""
    name = "PHP coverage"
    try:
        if report.is_symlink() or not report.is_file() or report.stat().st_size > 16_000_000:
            raise ValueError("coverage report")
        expected = {p.resolve() for p in files if p.suffix == ".php" and p.is_relative_to(directory / "src")}
        project = ET.parse(report).getroot().find("project")
        seen = set()
        covered = total = 0
        for item in project.iter("file"):
            path = (directory / item.attrib["name"]).resolve()
            if path not in expected or path in seen:
                raise ValueError("file inventory")
            seen.add(path)
            metrics = item.find("metrics").attrib
            hits, lines = int(metrics["coveredstatements"]), int(metrics["statements"])
            if not 0 <= hits <= lines:
                raise ValueError("line totals")
            covered += hits
            total += lines
        totals = project.find("metrics").attrib
        if (
            not total
            or seen != expected
            or (covered, total) != (int(totals["coveredstatements"]), int(totals["statements"]))
        ):
            raise ValueError("coverage scope")
    except (OSError, ET.ParseError, AttributeError, KeyError, ValueError):
        return record(
            name, "Incomplete", "No verified PHP coverage. Check PCOV, the src/ filter and the Clover report."
        )
    record(
        name,
        "Advisory",
        f"{covered / total:.1%} of executable lines covered · {covered}/{total} lines in {len(seen)} source files.",
    )


def known_diagnostics(project, base):
    """Match only the reviewed rule, file and unique surrounding source lines."""
    known = Counter()
    for entry in project.get("known_phpstan", []):
        path, line = entry["path"], entry["line"]
        if not safe_path(path) or Path(path).is_absolute() or line < 2:
            raise ValueError("baseline entry")
        if path not in baseline or not Path(path).is_file():
            continue
        original = git("show", base + ":" + path).splitlines()
        current = Path(path).read_text().splitlines()
        context = original[line - 2 : line + 1]
        if len(context) != 3:
            raise ValueError("baseline context")
        matches = [i + 2 for i in range(len(current) - 2) if current[i : i + 3] == context]
        if len(matches) == 1:
            known.update((path, matches[0], rule) for rule in entry["rules"])
    return known


def static(name, cmd, directory, known):
    r = run(cmd, directory)
    if r.returncode not in (0, 1):
        raise RuntimeError(name)
    data = json.loads(r.stdout)
    entries = [
        (k, v["line"], v.get("identifier", "PHPStan"))
        for k, info in data["files"].items()
        for v in info["messages"]
    ]
    if data.get("errors"):
        raise RuntimeError(name)
    if r.returncode and not entries:
        raise RuntimeError(name)
    if not entries:
        return record(name, "OK", "No issues found.")
    for path, line, rule in entries[:50]:
        raw = Path(path)
        if not raw.is_absolute():
            raw = directory / raw
        rel = raw.resolve().relative_to(ROOT).as_posix()
        identity = (rel, line, rule)
        historic = known[identity] > 0
        if historic:
            known[identity] -= 1
        rule = rule if re.fullmatch(r"[\w./@-]{1,70}", rule) else name
        reason = "existing finding" if historic else "new or changed finding"
        hint = {
            "return.type": "Match the returned value to the declared return type.",
            "varTag.variableNotFound": "Use the correct variable name in the @var annotation.",
        }.get(rule, "Review the reported rule and expected type.")
        record(name, "Warning" if historic else "Failed", f"{rule} · {reason}. {hint}", rel, line)
    if len(entries) > 50:
        record(name, "Failed", f"{len(entries)} findings. Review required beyond the first 50 annotations.")


def php(p, d, action, base):
    manifest = d / "composer.json"
    if action == "composer":
        if not (d / "composer.lock").is_file():
            return record("Composer", "Failed", "Commit composer.lock.", manifest)
        config = json.loads(manifest.read_text())
        plugins = config.get("config", {}).get("allow-plugins", {})
        allowed = {"php-http/discovery", "phpstan/extension-installer", "symfony/flex", "symfony/runtime"}
        if plugins is not False and (
            not isinstance(plugins, dict)
            or any(type(v) is not bool or (v and k not in allowed) for k, v in plugins.items())
        ):
            return record(
                "Composer", "Failed", "Review the project plugin list against the shared policy.", manifest
            )
        phase(
            "Composer validate",
            execute,
            "Composer validate",
            ["composer", "--no-plugins", "--no-scripts", "validate", "--no-check-publish"],
            d,
            manifest,
            "Synchronize composer.json and composer.lock.",
        )
        if not phase(
            "Composer install",
            execute,
            "Composer install",
            ["composer", "install", *(["--no-plugins"] if plugins is False else []),
             "--no-scripts", "--no-progress", "--no-interaction", "--prefer-dist"],
            d,
            d / "composer.lock",
            "Check the lockfile, PHP version and extensions.",
            300,
        ):
            return record("Symfony and tests", "Skipped", "Composer installation failed.", manifest)
        phase(
            "PHP platform",
            execute,
            "Platform",
            ["composer", "--no-plugins", "check-platform-reqs"],
            d,
            manifest,
            "Match required PHP versions and extensions.",
        )

    dotenv = d / ".env"
    if not dotenv.exists():
        with dotenv.open("x") as f:
            f.write("APP_ENV=test\n")
    if action == "symfony":
        console = ["php", "bin/console", "--env=test", "--no-ansi", "--no-interaction"]
        for cmd, path in [("lint:yaml", "config"), ("lint:twig", "templates"), ("lint:container", "")]:
            if path and not (d / path).is_dir():
                record(cmd, "Not applicable", "Directory missing.", manifest)
            else:
                phase(
                    cmd,
                    execute,
                    cmd,
                    console + [cmd] + ([path] if path else []),
                    d,
                    d / (path or "config/services.yaml"),
                    "Check syntax, registered services and test environment variables.",
                )
        if (d / "config/packages/doctrine.yaml").exists():
            phase(
                "Doctrine",
                execute,
                "Doctrine",
                console + ["doctrine:schema:validate", "--skip-sync"],
                d,
                d / "config/packages/doctrine.yaml",
                "Verify Doctrine mappings in the test environment.",
            )
    if action == "phpunit":
        if p["phpunit"]:
            report = temp / "clover.xml"
            cmd = [
                "php",
                "vendor/bin/phpunit",
                "--fail-on-empty-test-suite",
                *(["--coverage-filter", "src"] if (d / "src").is_dir() else []),
                "--coverage-clover",
                str(report),
                "--log-junit",
            ]
            phase("PHPUnit", unit, "PHPUnit", cmd, d, d / "phpunit.xml.dist")
            coverage(report, d)
        else:
            record("PHPUnit", "Not applicable", "No *Test.php class detected.", manifest)
    if action == "stan":
        phase(
            "PHPStan",
            static,
            "PHPStan",
            [
                "php",
                "vendor/bin/phpstan",
                "analyse",
                "--no-progress",
                "--error-format=json",
            ],
            d,
            known_diagnostics(p, p.get("reference", base)),
        )
    if action == "style":
        style = run(
            [
                "php",
                "vendor/bin/php-cs-fixer",
                "fix",
                "--dry-run",
                "--using-cache=no",
                "--config=.php-cs-fixer.dist.php",
            ],
            d,
        )
        record(
            "PHP CS Fixer",
            {0: "OK", 8: "Warning"}.get(style.returncode, "Infrastructure"),
            {
                0: "Formatting checks passed.",
                8: "Formatting differences detected. Run PHP CS Fixer locally.",
            }.get(
                style.returncode,
                "Check the PHP CS Fixer version and configuration (exit code " + str(style.returncode) + ").",
            ),
            d / ".php-cs-fixer.dist.php",
        )
    return True


def browser_config():
    return {
        "testDir": "./tests/e2e",
        "forbidOnly": True,
        "workers": 1,
        "reporter": "json",
        "use": {"browserName": "chromium"},
        "webServer": {
            "command": "php -S 127.0.0.1:8075 -t public public/index.php",
            "url": "http://127.0.0.1:8075",
            "timeout": 30000,
        },
    }


def playwright(d, calculator, serve_php=False):
    tool = "node_modules/.bin/playwright"
    if not execute(
        "Chromium",
        [tool, "install", "chromium"],
        d,
        d / "package-lock.json",
        "Check the Chromium download and browser dependencies.",
        240,
    ):
        return

    args = [tool, "test", "--forbid-only", "--workers=1", "--reporter=json"]
    if calculator:
        config = d / "playwright.ci.cjs"
        with config.open("x") as f:
            f.write("module.exports = " + json.dumps(browser_config()))
        args.extend(["--config", str(config.resolve())])
    if serve_php:
        # The project's regular CI provisions this origin with Docker. Provide
        # the same local origin for the independent shared job.
        with sp.Popen(
            ["php", "-S", "127.0.0.1:8088", "-t", "public"], cwd=d, env=env,
            stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL,
        ) as server:
            try:
                ready = False
                for _ in range(40):
                    if server.poll() is not None:
                        break
                    try:
                        with urllib.request.urlopen("http://127.0.0.1:8088/", timeout=1) as response:
                            if response.status == 200 and server.poll() is None:
                                ready = True
                                break
                    except OSError:
                        pass
                    time.sleep(0.25)
                if not ready:
                    return record("Playwright", "Failed", "PHP test server unavailable.", d / "public/index.php")
                r = run(args, d, 300)
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=5)
                    except sp.TimeoutExpired:
                        server.kill()
    else:
        r = run(args, d, 300)
    browser_result(r, d / ("e2e" if (d / "e2e").is_dir() else "tests/e2e"))


def browser_errors(report):
    """Report only tracked test locations and numeric HTTP assertions, never responses."""
    suites = list(report.get("suites", []))
    failures = set()
    while suites and len(failures) < 8:
        suite = suites.pop()
        suites.extend(suite.get("suites", []))
        for spec in suite.get("specs", []):
            for test in spec.get("tests", []):
                if test.get("status") != "unexpected":
                    continue
                for result in test.get("results", []):
                    error = result.get("error") or {}
                    location = error.get("location") or spec
                    file = safe_path(location.get("file", ""))
                    line = location.get("line")
                    if not file or not re.fullmatch(r"[\w./-]+\.(?:spec|test)\.[jt]sx?", file):
                        continue
                    if type(line) is not int or not 1 <= line <= 100000:
                        continue
                    message = re.sub(r"\x1b\[[0-9;]*m", "", error.get("message", ""))
                    codes = re.search(r"Expected:\s*([1-5]\d\d)\s+Received:\s*([1-5]\d\d)\b", message)
                    detail = f"{file[-60:]} L{line}"
                    if codes:
                        detail += f" expected {codes[1]}, received {codes[2]}"
                    failures.add(detail)
    return ". ".join(sorted(failures)[:2])


def browser_result(proc, source):
    report = json.loads(proc.stdout)
    stats = report["stats"]
    passed, failed, skipped, flaky = (stats[k] for k in ("expected", "unexpected", "skipped", "flaky"))
    if any(type(n) is not int or n < 0 for n in (passed, failed, skipped, flaky)):
        raise ValueError("Playwright totals")
    status = "Warning" if skipped or flaky else "OK"
    message = f"{passed} passed, {failed} failed, {skipped} skipped."
    if flaky:
        message += f" {flaky} flaky."
    if failed or proc.returncode or report.get("errors") or not (passed + flaky):
        status = "Failed"
        if failed:
            detail = browser_errors(report)
            if detail:
                message += " " + detail + "."
        else:
            message += " Check setup, test discovery and focused tests such as test.only()."
    return record("Playwright", status, message, source)


def eslint(d):
    root = "src" if (d / "src").is_dir() else "."
    args = ["node_modules/.bin/eslint", root, "--format", "json"]
    # Legacy ESLint scans .js by default. Flat configs own their file patterns.
    legacy = any(
        (d / name).is_file()
        for name in (
            ".eslintrc",
            ".eslintrc.json",
            ".eslintrc.js",
            ".eslintrc.cjs",
            ".eslintrc.yml",
            ".eslintrc.yaml",
        )
    )
    if legacy and not any(d.glob("eslint.config.*")):
        extensions = {
            p.suffix for p in files if p.is_relative_to(d / root) and not plan.IGNORE.intersection(p.parts)
        }
        selected = sorted(extensions & {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
        if selected:
            args.extend(["--ext", ",".join(selected)])
    result = run(args, d)
    if result.returncode not in (0, 1):
        return record("ESLint", "Failed", "Check ESLint configuration and file patterns.", d / "package.json")
    data = json.loads(result.stdout)
    if not isinstance(data, list) or not data:
        raise ValueError("ESLint file inventory")
    issues = []
    for entry in data:
        path = (d / entry["filePath"]).resolve().relative_to(ROOT)
        for item in entry["messages"]:
            level = item["severity"]
            if level not in (1, 2):
                raise ValueError("ESLint severity")
            rule = item.get("ruleId") or "parser"
            if not re.fullmatch(r"[a-zA-Z0-9_@/.-]{1,90}", rule):
                rule = "lint"
            issues.append((level, path, item.get("line", 1), rule))
    if bool(result.returncode) != any(level == 2 for level, *_ in issues):
        raise ValueError("ESLint result")
    for level, path, line, rule in sorted(issues, key=lambda row: -row[0])[:50]:
        record("ESLint", "Failed" if level == 2 else "Warning", f"Review the {rule} diagnostic.", path, line)
    if not issues:
        record("ESLint", "OK", f"{len(data)} files checked.")
    if len(issues) > 50:
        record("ESLint", "Warning", f"{len(issues)} findings. Showing 50 with errors first.")


def node(p, d, action):
    lock = d / "package-lock.json"
    if not lock.is_file():
        return record("npm", "Failed", "Commit package-lock.json.", d / "package.json")
    if action == "npm":
        if not phase(
            "npm ci",
            execute,
            "npm ci",
            ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
            d,
            lock,
            "Synchronize the npm lockfile and Node version.",
            300,
        ):
            return record("Node", "Skipped", "Installation failed. Tests and build are unavailable.", lock)
    cli = "node_modules/.bin/"
    manifest = d / "package.json"
    if action == "eslint":
        eslint(d)
    if action == "tsc":
        execute(
            "TypeScript",
            [cli + "tsc", "--noEmit", "--pretty", "false"],
            d,
            d / "tsconfig.json",
            "Review the types and compiler settings.",
        )
    if action == "vitest":
        unit("Vitest", [cli + "vitest", "run", "--reporter=junit", "--outputFile"], d, manifest)
    if action == "playwright":
        playwright(d, p["calculator"], p.get("serve_php", False))
    if action != "build":
        return
    expected = seed_next_build(d)
    if execute(
        "Build", ["npm", "run", "build"], d, manifest, "Reproduce the build with the locked dependencies.", 420
    ):
        outputs = [d / f for f in ("dist", "build", ".next", "out") if (d / f).is_dir()]
        if not outputs:
            record("Build", "Warning", "No recognized distribution directory to scan.", manifest)
        for folder in outputs:
            if folder.is_symlink() or not folder.resolve().is_relative_to(ROOT):
                raise ValueError("build directory")
            phase("Build scan", leaks, folder, expected if folder.name == ".next" else None)
            for item in folder.rglob("*"):
                if item.name.startswith(".env") or item.suffix in (".pem", ".sql", ".bak", ".key"):
                    record("Build", "Failed", "Remove sensitive files from the distribution.", item)


def flutter(d):
    manifest = d / "pubspec.yaml"
    locked = (d / "pubspec.lock").is_file()
    if not locked:
        record("Flutter", "Warning", "Commit a lockfile for reproducible builds.", manifest)
    if not execute(
        "Dart pub",
        ["flutter", "pub", "get"] + (["--enforce-lockfile"] if locked else []),
        d,
        manifest,
        "Check SDK and package constraints.",
    ):
        return
    phase("Dart packages", osv, d / "pubspec.lock")
    execute(
        "Dart",
        ["flutter", "analyze", "--no-fatal-infos", "--no-fatal-warnings"],
        d,
        manifest,
        "Review Dart analysis errors.",
    )
    if any((d / "test").rglob("*_test.dart")):
        execute("Flutter tests", ["flutter", "test"], d, manifest, "Review the failing Flutter tests.")
    if (d / "web").is_dir():
        if execute(
            "Flutter web",
            ["flutter", "build", "web", "--release"],
            d,
            manifest,
            "Check the web target and SDK.",
            420,
        ):
            phase("Build scan", leaks, d / "build/web")


def styled(code, label):
    if not os.getenv("GITHUB_ACTIONS") or os.getenv("NO_COLOR"):
        return label
    return f"\033[{code}m{label}\033[0m"


def step_log():
    """Render the result inside its own job step. Never echo raw command output."""
    labels = {
        "Advisory": ("1;36", "◆  METRICS"),
        "Incomplete": ("1;33", "!  INCOMPLETE"),
        "OK": ("1;32", "✓  PASS"),
        "Warning": ("1;33", "!  REVIEW"),
        "Not applicable": ("2", "–  N/A"),
        "Skipped": ("2", "–  SKIPPED"),
        "Unavailable": ("1;31", "×  UNAVAILABLE"),
        "Infrastructure": ("1;31", "×  RUNNER ERROR"),
        "Failed": ("1;31", "×  FAIL"),
    }
    ordered = sorted(rows, key=lambda r: 0 if r[1] in BAD else 1 if r[1] == "Warning" else 2)
    counts = Counter((tool, where) for tool, status, where, _ in ordered if status == "Warning")
    notified = set()
    for i, (tool, status, where, msg) in enumerate(ordered):
        if i == 4 and len(ordered) > 6:
            print("::group::More findings · " + str(len(ordered) - 4))
        code, label = labels[status]
        loc = "" if where == "—" else "   " + styled("36", where)
        print("\n  " + styled(code, label) + "   " + styled("1", tool) + loc)
        print("  " + msg + "\n")
        if status in BAD or status in ("Warning", "Incomplete"):
            kind = "error" if status in BAD else "warning"
            if status == "Warning" and counts[tool, where] > 1:
                if (tool, where) in notified:
                    continue
                notified.add((tool, where))
                msg = f"{counts[tool, where]} findings here. See the {tool} step for all details. First finding: {msg}"
            path, _, line = where.rpartition(" L")
            pos = f" file={path},line={line}," if safe_path(path) and path and line.isdigit() else " "
            print(f"::{kind}{pos}title={tool}::{msg}")
    if len(ordered) > 6:
        print("::endgroup::")


def summary():
    from html import escape
    from urllib.parse import quote

    repo = os.getenv("GITHUB_REPOSITORY", "")
    sha = os.getenv("GITHUB_SHA", "")
    run_id = os.getenv("GITHUB_RUN_ID", "")
    remote = f"https://github.com/{repo}"
    valid = bool(
        re.fullmatch(r"[\w.-]+/[\w.-]+", repo) and re.fullmatch("[a-f0-9]{40}", sha) and run_id.isdigit()
    )
    url = f"{remote}/actions/runs/{run_id}"
    failed = [row for row in rows if row[1] in BAD]
    warnings = [row for row in rows if row[1] == "Warning"]
    passed = [row for row in rows if row[1] == "OK"]
    metrics_rows = [r for r in rows if r[1] == "Advisory" and not r[0].startswith("jscpd · ")]
    languages = [r for r in rows if r[1] == "Advisory" and r[0].startswith("jscpd · ")]
    incomplete = [r for r in rows if r[1] == "Incomplete"]
    skipped = [row for row in rows if row[1] in ("Not applicable", "Skipped")]
    blocked = bool(failed) or not rows
    warnings += incomplete
    accent = "1;31" if blocked else ("1;33" if warnings else "1;32")
    title = "Action required" if blocked else ("Passed with warnings" if warnings else "All checks passed")
    if incomplete and not blocked:
        title = "Required checks passed · advisory report incomplete"
    icon = "🔴" if blocked else ("🟠" if warnings else "🟢")
    tools = list(dict.fromkeys(r[0] for r in failed))
    warning_label = "warning" if len(warnings) == 1 else "warnings"
    metrics = f"{len(passed)} passed  ·  {len(tools)} blocked  ·  {len(warnings)} {warning_label}  ·  {len(skipped)} not run"
    print("\n  " + styled(accent, title.upper()) + "\n  " + metrics + "\n")
    for name in tools:
        fail = next(row for row in failed if row[0] == name)
        print("  " + styled("1;31", "×  " + name) + "   " + styled("36", fail[2]) + "\n  " + fail[3] + "\n")
    for row in metrics_rows + incomplete:
        print("  " + styled("36" if row[1] == "Advisory" else "33", row[0]) + "   " + row[3])
    for test in (r for r in passed if r[0] in ("PHPUnit", "Playwright")):
        print("  " + styled("32", "✓  " + test[0]) + "   " + test[3])
    if valid:
        print("\n  Checked revision  " + sha + "\n  Full report       " + url + "\n")
    lines = [f"<h2>{icon} {title}</h2>"]
    if valid:
        lines.append(
            f'<p><strong>{escape(repo)}</strong> &nbsp;·&nbsp; <a href="{remote}/commit/{sha}"><code>{sha[:8]}</code></a> &nbsp;·&nbsp; <a href="{url}">View run logs ↗</a></p>'
        )
    lines.append(
        f"<p><strong>{len(passed)}</strong> passed &nbsp; · &nbsp; <strong>{len(tools)}</strong> blocked &nbsp; · &nbsp; <strong>{len(warnings)}</strong> {warning_label}</p>"
    )

    def item(row):
        tool, status, where, msg = row
        loc = ""
        path, _, line = where.rpartition(" L")
        if where != "—":
            target = escape(where)
            if (
                valid
                and path
                and line.isdigit()
                and safe_path(path)
                and Path(path).is_file()
                and tool != "Gitleaks"
            ):
                target = f'<a href="{remote}/blob/{sha}/{quote(path)}#L{line}">{target}</a>'
            loc = f" &nbsp; <code>{target}</code>"
        return f"<p><strong>{escape(tool)}</strong>{loc}<br>{escape(msg)}</p>"

    def section(heading, group):
        if not group:
            return
        lines.append(f"<details><summary><strong>{heading} · {len(group)}</strong></summary>")
        lines.extend(item(r) for r in group[:150])
        if len(group) > 150:
            lines.append("<p>See step logs for additional results.</p>")
        lines.append("</details>")

    if failed:
        lines.append("<h3>Fix first</h3>")
        lines.extend(item(r) for r in failed[:6])
        section("Other failures", failed[6:])
    tests = [r for r in passed + warnings if r[0] in ("PHPUnit", "Playwright")]
    if tests:
        lines.append("<h3>Tests</h3>")
        lines.extend(item(r) for r in tests)
    if metrics_rows or incomplete:
        lines.append("<h3>Code quality · Advisory</h3>")
        lines.append("<p>These findings guide review and do not block the build.</p>")
        lines.extend(item(r) for r in metrics_rows + incomplete)
        section("Language breakdown", languages)
    lines.append("<hr>")
    if warnings:
        counts = Counter(r[0] for r in warnings if r not in incomplete and r not in tests)
        for name in counts:
            section(escape(name) + " findings", [r for r in warnings if r[0] == name])
    section("Passed checks", [r for r in passed if r not in tests])
    section("Skipped and not applicable", skipped)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print("\n\n".join(lines), file=out)
    return int(blocked)


def html_check():
    import html.parser

    targets = [
        p
        for p in files
        if p.suffix.lower() == ".html" and not set(p.parts) & {"vendor", "node_modules", "Library"}
    ]

    class Links(html.parser.HTMLParser):
        def handle_starttag(self, tag, attrs):
            if tag not in ("img", "script", "link"):
                return
            for key, val in attrs:
                if key not in ("src", "href") or not val or re.search(r"^(/|#|[a-z]+:)|[{}%$]", val, re.I):
                    continue
                target = (page.parent / val.split("#")[0].split("?")[0]).resolve()
                if target.is_relative_to(ROOT) and not target.exists():
                    record(
                        "HTML",
                        "Warning",
                        "Missing relative asset. Check the path or build output.",
                        page,
                        self.getpos()[0],
                    )

    before = len(rows)
    for page in targets:
        parser = Links()
        parser.feed(page.read_text(errors="replace"))
        parser.close()
    if len(rows) == before:
        record("HTML", "OK", f"{len(targets)} HTML pages checked for missing local assets.")


def perform(key, cfg):
    if key == "inventory":
        previous(cfg)
        cfg.update(plan.detect(files, os.getenv("GITHUB_REPOSITORY"), cfg["base"]))
        with (state / "plan.json").open("x") as out:
            json.dump(cfg, out)
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("php_version=" + cfg["php_version"], file=out)
            print("stages=" + json.dumps(cfg["stages"]), file=out)
        print(
            f"  {len(cfg['projects'])} components · {len(cfg['stages']) + 1} selected stages including the report"
        )
        if not cfg["projects"]:
            record("Dependencies", "Not applicable", "No supported package manifest.")
        if not {"phpunit", "playwright", "vitest", "flutter"}.intersection(cfg["stages"]):
            record("Tests", "Not applicable", "No test suite identified during initial review.")
        return
    if key == "secrets":
        return leaks()
    if key == "security":
        return security()
    if key == "actions":
        return infra(cfg)
    if key == "quality":
        return quality()
    if key == "docker":
        for path in cfg["docker"]:
            if ".override." in path and path.replace(".override.", ".") not in cfg["docker"]:
                record("Compose", "Failed", "No base configuration selected for this override.", path)
                continue
            phase("Containers", docker, Path(path))
        return
    if key == "php":
        return lint_files({".php", ".phtml"}, ["php", "-l"], "PHP", "Check PHP syntax.")
    if key == "js":
        return lint_files({".js", ".mjs", ".cjs"}, ["node", "--check"], "Node", "Check JavaScript syntax.")
    if key == "shell":
        return lint_files(
            {".sh"}, ["shellcheck", "--severity=error"], "ShellCheck", "Review this script with ShellCheck."
        )
    if key == "html":
        return html_check()
    for component in cfg["projects"]:
        if component.get(key) is True:
            phase(key, component_check, component, key, cfg["base"])


def component_check(p, action, base):
    d = Path(p["path"])
    if d.is_absolute() or ".." in d.parts or not d.resolve().is_relative_to(ROOT) or not d.is_dir():
        return record("Component", "Failed", "Missing or invalid component directory.")
    if action in ("osvphp", "osvnode"):
        lock = d / ("composer.lock" if action == "osvphp" else "package-lock.json")
        if not lock.is_file():
            return record("OSV", "Failed", "Commit the required dependency lockfile.", lock)
        return osv(lock)
    if action == "flutter":
        return flutter(d)
    if action not in ("composer", "npm"):
        name = "composer" if p["kind"] == "php" else "npm"
        if not (state / (name + ".json")).is_file() or any(r[1] in BAD for r in read_rows(name)):
            return record(action, "Skipped", "Required installation failed or was skipped.", d)
    if p["kind"] == "php":
        return php(p, d, action, base)
    if p["kind"] == "node":
        return node(p, d, action)
    raise ValueError("profile")


def read_rows(key):
    path = state / (key + ".json")
    if path.is_symlink() or path.stat().st_size > 2000000:
        raise ValueError("report")
    data = json.loads(path.read_text())
    if not data or not all(
        isinstance(row, list) and len(row) == 4 and all(isinstance(x, str) for x in row) for row in data
    ):
        raise ValueError("result")
    for name, status, where, message in data:
        if status not in BAD | {"OK", "Warning", "Skipped", "Not applicable", "Advisory", "Incomplete"}:
            raise ValueError("unrecognized check status")
        if any(len(s) > 400 or re.search(r"[\x00-\x1f\x7f]|::|##\[", s) for s in (name, where, message)):
            raise ValueError("unsafe report field")
    return data


def advisory(key, cfg):
    import importlib.util

    try:
        spec = importlib.util.spec_from_file_location("advisory", Path(__file__).with_name("advisory.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    except Exception:
        return record(ADVISORY[key], "Incomplete", "Quality module could not load.")
    try:
        module.review(sys.modules[__name__], key, cfg)
    except module.Incomplete as exc:
        record(ADVISORY[key], "Incomplete", str(exc))
    except Exception as exc:
        record(
            ADVISORY[key],
            "Incomplete",
            f"Analysis unavailable ({type(exc).__name__}). Check the pinned tool and report format.",
        )


def main():
    global temp, state
    key = sys.argv[1]
    state = Path(os.environ["RUNNER_TEMP"]) / "quality-results"
    state.mkdir(exist_ok=True, mode=0o700)
    if key == "inventory":
        before = os.getenv("BASE_SHA", "")
        if (
            not re.fullmatch("[0-9a-f]{40}", before)
            or before == "0" * 40
            or run(["git", "cat-file", "-e", before + "^{commit}"]).returncode
        ):
            before = git("rev-parse", "HEAD").strip()
        cfg = {"stages": ["inventory"], "base": before}
    else:
        path = state / "plan.json"
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 500000:
            print("::error::Missing or invalid source inventory.")
            return 1
        cfg = json.loads(path.read_text())
    if not cfg["stages"] or any(not re.fullmatch("[a-z0-9]+", s) for s in cfg["stages"]):
        raise ValueError("steps")
    if key == "summary":
        for stage in cfg["stages"]:
            try:
                rows.extend(read_rows(stage))
            except Exception:
                if stage in ADVISORY:
                    record(ADVISORY[stage], "Incomplete", "No verified report. Check the advisory step.")
                else:
                    record(stage, "Infrastructure", "Missing step or invalid report.")
        if os.getenv("JOB_STATUS", "success") != "success" and not any(r[1] in BAD for r in rows):
            record("Setup", "Infrastructure", "An earlier GitHub Actions step failed.")
        result = summary()
        # A previous failing step already fails the job. Avoid a duplicate error for publishing the report.
        return 0 if os.getenv("JOB_STATUS") == "failure" else result
    if key not in cfg["stages"]:
        return 1
    with tempfile.TemporaryDirectory() as work:
        temp = Path(work)
        if key != "inventory":
            if not phase("Revision", previous, cfg):
                step_log()
                return 1
            rows.clear()
        if key in ADVISORY:
            advisory(key, cfg)
        else:
            phase(key, perform, key, cfg)
        if not rows:
            record(key, "Infrastructure", "This step returned no usable result.")
        step_log()
        with (state / (key + ".json")).open("x") as out:
            json.dump(rows, out, ensure_ascii=False)
        return int(any(r[1] in BAD for r in rows))


if __name__ == "__main__":
    sys.exit(main())
