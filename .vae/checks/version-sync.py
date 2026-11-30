"""AGENTS.md: README, VALIDATION, CHANGELOG and package.json name the same release version."""
import json
import pathlib
import sys

root = pathlib.Path(__file__).resolve().parents[2]
version = json.loads((root / "package.json").read_text())["version"]
expected = {
    "README.md": f"# defuss-auth {version}",
    "VALIDATION.md": f"# Verification evidence: v{version} ",
    "CHANGELOG.md": f"## {version} ",
}
stale = [f"{page}: expected a line starting with '{prefix.strip()}'" for page, prefix in expected.items()
         if not any(line.startswith(prefix) or line == prefix.strip() for line in (root / page).read_text().splitlines())]
if stale:
    print(f"package.json version {version} is out of sync; update:\n" + "\n".join(stale))
    sys.exit(1)
