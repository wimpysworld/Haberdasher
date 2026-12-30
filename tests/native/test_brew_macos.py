"""Native macOS Homebrew acceptance against a loopback miniserve tap."""

from __future__ import annotations

import io
import os
import secrets
import shutil
import subprocess
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from haberdasher import publish
from haberdasher.config import Config, Policy, StoragePolicy
from haberdasher.formats import brew
from haberdasher.runtime import private_workspace
from haberdasher.storage import LocalStore
from tests.native.test_brew import REPOSITORY, GitHub
from tests.support.http import serve
from tests.support.keys import disposable_key
from tests.unit.test_brew import app_zip

pytestmark = pytest.mark.skipif(sys.platform != "darwin", reason="macOS native Homebrew test")

SAMPLE_FORMULA = """\
class SampleTool < Formula
  desc "Sample tool for native Homebrew acceptance"
  homepage "https://github.com/wimpysworld/fixture"
  url "https://example.invalid/sample-tool-1.0.0.tar.gz"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license "MIT"

  def install
    bin.install "sample-tool"
  end

  test do
    assert_equal "sample-tool 1.0.0", shell_output("#{bin}/sample-tool").strip
  end
end
"""


def _formula_tarball(name: str, version: str, body: str) -> bytes:
    buffer = io.BytesIO()
    prefix = f"{name}-{version}"
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        formula_bytes = body.encode("utf-8")
        formula_info = tarfile.TarInfo(f"{prefix}/Formula/{name}.rb")
        formula_info.size = len(formula_bytes)
        formula_info.mode = 0o644
        archive.addfile(formula_info, io.BytesIO(formula_bytes))

        script = f"#!/usr/bin/env bash\necho '{name} {version}'\n".encode()
        script_info = tarfile.TarInfo(f"{prefix}/{name}")
        script_info.size = len(script)
        script_info.mode = 0o755
        archive.addfile(script_info, io.BytesIO(script))
    return buffer.getvalue()


def _brew_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOMEBREW_NO_AUTO_UPDATE"] = "1"
    env["HOMEBREW_NO_INSTALL_FROM_API"] = "1"
    env["HOMEBREW_NO_ANALYTICS"] = "1"
    return env


def test_native_homebrew_installs_formula_and_cask(monkeypatch: pytest.MonkeyPatch) -> None:
    brew_bin = shutil.which("brew")
    assert brew_bin is not None, "brew is required on PATH for macOS native acceptance"
    true_binary = Path("/usr/bin/true")
    assert true_binary.is_file()
    macho_bytes = true_binary.read_bytes()
    assert brew.macho_architectures(macho_bytes[:4096])

    env = _brew_env()

    def run_brew(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        result = subprocess.run(
            [brew_bin, *args],
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )
        if check and result.returncode != 0:
            raise AssertionError(
                f"brew {' '.join(args)} failed ({result.returncode}):\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )
        return result

    tap = f"wimpysworld/ci-{secrets.token_hex(4)}"
    with disposable_key() as key, private_workspace() as fixtures:
        monkeypatch.setenv("HD_SIGNING_KEY_FILE", str(key.key_file))
        public_root = fixtures.root / "store" / "public"
        public_root.mkdir(parents=True)
        with serve(public_root) as http:
            monkeypatch.setitem(
                brew.PUBLIC, "brew", ("haberdasher-brew", http.url("brew").rstrip("/"))
            )
            app = app_zip(fixtures.root / "app.zip", "Sample App.app", macho_bytes)
            github = GitHub(
                {
                    "sample-tool-1.0.0.homebrew.tar.gz": _formula_tarball(
                        "sample-tool", "1.0.0", SAMPLE_FORMULA
                    ),
                    "sample-bin-macos-universal": macho_bytes,
                    "sample-app-macos-universal": macho_bytes + b"bare",
                    "sample-app-1.0.0-macos.zip": app.read_bytes(),
                }
            )
            storage = StoragePolicy("local", {"brew": str(public_root / "brew")})
            store = LocalStore(storage)
            config = Config((REPOSITORY,))
            policy = Policy(storage, key.fingerprint)
            with private_workspace() as runtime:
                github.bind(runtime)
                result = publish.reconcile(
                    config,
                    policy,
                    store=store,
                    runtime=runtime,
                    now=datetime(2026, 11, 11, tzinfo=UTC),
                )
            assert result.packages == 3 and result.repositories == ("brew",)

            try:
                run_brew("tap", tap, http.url("brew/tap.git"))
                run_brew("trust", tap)

                info = run_brew("info", f"{tap}/sample-tool")
                assert "sample-tool" in info.stdout and "1.0.0" in info.stdout
                run_brew("install", f"{tap}/sample-tool")
                formula_prefix = Path(run_brew("--prefix", "sample-tool").stdout.strip())
                executed = subprocess.run(
                    [str(formula_prefix / "bin" / "sample-tool")],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                assert executed.stdout.strip() == "sample-tool 1.0.0"
                run_brew("test", f"{tap}/sample-tool")
                run_brew("uninstall", "sample-tool")

                cask_info = run_brew("info", "--cask", f"{tap}/sample-bin")
                assert "sample-bin" in cask_info.stdout and "1.0.0" in cask_info.stdout
                run_brew("install", "--cask", f"{tap}/sample-bin")
                brew_prefix = Path(run_brew("--prefix").stdout.strip())
                cask_exec = subprocess.run(
                    [str(brew_prefix / "bin" / "sample-bin")],
                    check=True,
                    capture_output=True,
                )
                assert cask_exec.returncode == 0
                run_brew("uninstall", "--cask", "sample-bin")

                run_brew("install", "--cask", f"{tap}/sample-app")
                command = brew_prefix / "bin" / "sample-app"
                assert command.resolve().parts[-4:] == ("Sample App.app", "Contents", "MacOS", "X")
                subprocess.run([str(command)], check=True, capture_output=True)
                run_brew("uninstall", "--cask", "sample-app")
            finally:
                run_brew("uninstall", "--force", "sample-tool", check=False)
                run_brew("uninstall", "--cask", "--force", "sample-bin", "sample-app", check=False)
                run_brew("untrust", tap, check=False)
                run_brew("untap", "--force", tap, check=False)
