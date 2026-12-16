"""Verify the contents of the built wheel and sdist before they are installed.

Run against the ``dist/`` directory produced by ``python -m build``. Checks
that both archives carry what users and reviewers rely on (package code,
``py.typed``, license, readme, build metadata), that the wheel does not leak
the test suite or examples, and that the wheel metadata keeps the core
package's promises: Python >= 3.9 and zero unconditional runtime
dependencies.

Usage:
    python scripts/check_distribution_contents.py dist
"""

from __future__ import annotations

import argparse
import sys
import tarfile
import zipfile
from pathlib import Path


def fail(message: str) -> "SystemExit":
    return SystemExit(f"distribution contents check FAILED: {message}")


def check_wheel(wheel: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        metadata_name = next((n for n in names if n.endswith(".dist-info/METADATA")), None)
        metadata_text = archive.read(metadata_name).decode("utf-8") if metadata_name else ""

    for required in ("safeagentl/__init__.py", "safeagentl/py.typed"):
        if required not in names:
            raise fail(f"{wheel.name} is missing {required}")
    if metadata_name is None:
        raise fail(f"{wheel.name} has no .dist-info/METADATA")
    if not any(n.endswith("dist-info/licenses/LICENSE") or n.endswith("dist-info/LICENSE") for n in names):
        raise fail(f"{wheel.name} does not ship the LICENSE file")
    leaked = [n for n in names if n.startswith(("tests/", "examples/"))]
    if leaked:
        raise fail(f"{wheel.name} leaks non-package files: {leaked}")

    if "Requires-Python: >=3.9" not in metadata_text:
        raise fail(f"{wheel.name} METADATA does not declare Requires-Python: >=3.9")
    for line in metadata_text.splitlines():
        if line.startswith("Requires-Dist:") and "extra ==" not in line:
            raise fail(f"{wheel.name} declares a runtime dependency: {line!r}")


def check_sdist(sdist: Path) -> None:
    with tarfile.open(sdist, "r:gz") as archive:
        names = archive.getnames()

    # Strip the leading "<name>-<version>/" prefix every sdist member carries.
    relative = {name.split("/", 1)[1] for name in names if "/" in name}
    for required in (
        "pyproject.toml",
        "README.md",
        "LICENSE",
        "src/safeagentl/__init__.py",
        "src/safeagentl/py.typed",
    ):
        if required not in relative:
            raise fail(f"{sdist.name} is missing {required}")
    if any(name.startswith(".git/") for name in relative):
        raise fail(f"{sdist.name} leaks the .git directory")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", help="Directory containing the built wheel and sdist.")
    args = parser.parse_args()
    dist_dir = Path(args.dist)

    wheels = sorted(dist_dir.glob("*.whl"))
    sdists = sorted(dist_dir.glob("*.tar.gz"))
    if len(wheels) != 1:
        raise fail(f"expected exactly one wheel in {dist_dir}, found {[w.name for w in wheels]}")
    if len(sdists) != 1:
        raise fail(f"expected exactly one sdist in {dist_dir}, found {[s.name for s in sdists]}")

    check_wheel(wheels[0])
    check_sdist(sdists[0])
    print(
        f"distribution contents check passed on Python {sys.version.split()[0]}: "
        f"{wheels[0].name} and {sdists[0].name} carry py.typed, license and metadata; "
        "wheel ships no tests/examples and declares zero runtime dependencies"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
