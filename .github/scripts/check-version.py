"""Check versioned product text and, on releases, the selected tag."""
from pathlib import Path
import re
import sys
import tomllib

version = tomllib.loads(Path("Cargo.toml").read_text("utf-8"))["workspace"]["package"]["version"]
tag = f"v{version}"
if len(sys.argv) > 1 and sys.argv[1] != tag:
    sys.exit(f"Expected release tag {tag}, got {sys.argv[1]!r}")

files = {
    "web/core.js": f"hubVersion: '{version}'",
    "web/index.html": f"Berth {tag}",
    "web/app.css": f"Berth {tag}",
    "README.md": f"Berth {tag}",
    "SECURITY.md": f"Berth {tag}",
    "skills/berth-deploy/SKILL.md": f"Berth {tag}",
    "skills/berth-deploy/references/lifecycle.md": tag,
    "skills/berth-deploy/references/runtime-and-api.md": "",
}
for path, required in files.items():
    text = Path(path).read_text("utf-8")
    if required not in text:
        sys.exit(f"{path} must contain {required!r}")
    versions = re.findall(r"\bv\d+\.\d+\.\d+(?:-[\w.-]*[\w-])?", text)
    stale = set(versions) - {tag}
    if stale:
        sys.exit(f"{path} contains stale versions {sorted(stale)}")
print(f"Version consistency verified for {tag}.")
