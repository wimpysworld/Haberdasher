from __future__ import annotations

import shutil
from pathlib import Path

from haberdasher.core import PreparedFormat, sha256_file


def copy_outputs(prepared: PreparedFormat, root: Path) -> list[Path]:
    paths: list[Path] = []
    for output in prepared.outputs:
        target = root / output.ref.key
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(output.local_path, target)
        assert sha256_file(target) == (output.ref.sha256, output.ref.size)
        paths.append(target)
    return paths
