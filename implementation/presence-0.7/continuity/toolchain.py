"""Locate optional project-local proof tools, or use executables installed on PATH."""

import os
from pathlib import Path

TOOLS = Path(
    os.environ.get(
        "PAPER_PRESENCE_TOOLS",
        Path(__file__).resolve().parents[1] / ".continuity-tools",
    )
)


def executable(name, variable):
    local = TOOLS / "bin" / name
    return os.environ.get(variable) or (str(local) if local.is_file() else name)
