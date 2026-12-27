"""Plan fixed checks from tracked inputs. Project files cannot supply commands or skips."""

import json
import re
from pathlib import Path

IGNORE = {"vendor", "node_modules", "dist", "build", "coverage", "var", ".next", ".git", "Library"}
CORE = ("inventory", "secrets", "security", "actions", "quality")
PHP = ("osvphp", "composer", "symfony", "phpunit", "stan", "style")
NODE = ("osvnode", "npm", "eslint", "tsc", "vitest", "playwright", "build")
COMPOSE = re.compile(r"(?:docker-)?compose(?:\.override)?\.ya?ml")
PILOT = "Haykes/Calculator-test"


def load_manifest(path):
    if path.is_symlink() or path.stat().st_size > 1_000_000:
        raise ValueError("manifest")
    data = json.loads(path.read_bytes())
    if not isinstance(data, dict):
        raise ValueError("manifest")
    return data


def detect(paths, repository, base):
    files = {path for path in paths if not IGNORE.intersection(path.parts)}
    extensions = {path.suffix.lower() for path in files}
    docker = sorted(str(p) for p in files if p.name == "Dockerfile" or COMPOSE.fullmatch(p.name))
    components = []
    php_version = "8.2"
    for path in sorted(files):
        if path.name not in {"composer.json", "package.json", "pubspec.yaml"}:
            continue
        if len(components) >= 32:
            raise ValueError("component limit")
        root = path.parent
        if path.name == "composer.json":
            manifest = load_manifest(path)
            # Only emit supported constants. Never pass manifest text to a workflow input.
            platform = manifest.get("config", {}).get("platform", {}).get("php")
            if isinstance(platform, str) and re.fullmatch(r"8\.4(?:\.\d+)?", platform):
                php_version = "8.4"
            deps = set(manifest.get("require", {})) | set(manifest.get("require-dev", {}))
            project = {
                "kind": "php",
                "composer": True,
                "osvphp": True,
                "symfony": root / "bin/console" in files and root / "symfony.lock" in files,
                "phpunit": any(p.is_relative_to(root / "tests") and p.name.endswith("Test.php") for p in files),
                "stan": "phpstan/phpstan" in deps or any(
                    root / name in files for name in ("phpstan.neon", "phpstan.neon.dist", "phpstan.dist.neon")
                ),
                "style": "friendsofphp/php-cs-fixer" in deps or root / ".php-cs-fixer.dist.php" in files,
            }
            if repository == PILOT and root == Path("."):
                # The two original diagnostics apply only to the uniquely matching source context.
                project["known_phpstan"] = [
                    dict(
                        path="src/Service/CalculatorService.php",
                        line=71,
                        rules=["return.type", "varTag.variableNotFound"],
                    )
                ]
                project["reference"] = "79a0dd7b7c2c6d6eb540a8e32bb2f7ab354b1380"
        elif path.name == "package.json":
            manifest = load_manifest(path)
            deps = set(manifest.get("dependencies", {})) | set(manifest.get("devDependencies", {}))
            scripts = manifest.get("scripts", {})
            project = {
                "kind": "node",
                "npm": True,
                "osvnode": True,
                "eslint": "eslint" in deps and "lint" in scripts,
                "tsc": "typescript" in deps and root / "tsconfig.json" in files,
                "vitest": "vitest" in deps,
                "playwright": "@playwright/test" in deps,
                "build": "build" in scripts,
                "calculator": repository == PILOT and root == Path("."),
                "serve_php": repository == "Haykes/Argentia" and root == Path(".")
                and root / "public/index.php" in files and root / "composer.json" in files,
            }
        else:
            project = {"kind": "flutter", "flutter": True}
        project["path"] = str(root)
        components.append(project)

    stages = list(CORE)
    options = {
        "docker": docker,
        "php": extensions & {".php", ".phtml"},
        "js": extensions & {".js", ".cjs", ".mjs"},
        "shell": ".sh" in extensions,
        "html": ".html" in extensions,
        "maintainability": any(
            "src" in p.parts[:-1] and "ci" not in p.parts and p.suffix == ".php" for p in files
        ),
        "web": extensions & {".js", ".mjs", ".cjs", ".jsx", ".ts", ".cts", ".mts", ".tsx", ".css"},
        "duplicates": True,
    }
    stages.extend(key for key, enabled in options.items() if enabled)
    stages.extend(key for key in (*PHP, *NODE, "flutter") if any(p.get(key) for p in components))
    return dict(base=base, projects=components, docker=docker, stages=stages, php_version=php_version)
