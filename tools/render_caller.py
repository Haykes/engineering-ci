"""Write a minimal workflow to stdout without changing a repository or contacting GitHub."""

import re
import sys
from pathlib import Path


def render(sha, branch):
    if not re.fullmatch(r"[a-f0-9]{40}", sha) or sha == "0" * 40:
        raise ValueError("Provide the full 40-character commit SHA of a reviewed workflow.")
    if (
        not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]*", branch)
        or any(item in branch for item in ("..", "//", "/."))
        or branch.endswith(("/", ".", ".lock"))
    ):
        raise ValueError("Provide the target repository's plain default branch name.")
    template = (Path(__file__).resolve().parents[1] / "examples/quality.yml").read_text()
    return template.replace("REPLACE_WITH_REVIEWED_COMMIT_SHA", sha).replace(
        "branches: [develop]", f"branches: ['{branch}']"
    )


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python3 -IB tools/render_caller.py COMMIT_SHA DEFAULT_BRANCH")
    try:
        sys.stdout.write(render(*sys.argv[1:]))
    except ValueError as exc:
        sys.exit(str(exc))
