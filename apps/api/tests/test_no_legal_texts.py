"""Legal texts (KVKK notices, active-testing terms) never ship in this public repository: the
authoritative copies are on the server (shared/legal, LEGAL_DIR), pinned by hash. .gitignore
keeps them out of casual adds; this catches a forced one."""

from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LEGAL_NAME = re.compile(r"^(kvkk|active-testing|terms|privacy|refunds)-.+\.txt$")
SKIP = {"node_modules", ".venv", ".git", ".next", "__pycache__", "dist", "build"}


def test_no_legal_text_in_the_repository() -> None:
    found = []
    for here, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP and not d.startswith(".")]
        found += [str(Path(here, f).relative_to(ROOT)) for f in files if LEGAL_NAME.match(f)]
    assert found == []
