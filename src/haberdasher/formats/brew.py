"""Homebrew formulae and casks in a Git tap that the bucket serves over dumb HTTP."""

from __future__ import annotations

import plistlib
import re
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from haberdasher import discovery
from haberdasher.config import PUBLIC, FormatPolicy
from haberdasher.core import (
    AdmittedAsset,
    InspectedAsset,
    JSONValue,
    NativeIdentity,
    PreparedFormat,
    RetainedFormat,
    UnsupportedAsset,
    VerifiedAsset,
)
from haberdasher.formats import mirror
from haberdasher.formats.mirror import compare as compare
from haberdasher.formats.mirror import version
from haberdasher.runtime import Runtime
from haberdasher.signing import SigningSession

TAP = "tap.git"
TAP_NAME = "wimpysworld/tap"
_CPU = {0x01000007: "intel", 0x0100000C: "arm"}
MH_EXECUTE = 2
MAX_PLIST = 1024 * 1024
MAX_FORMULA = 256 * 1024
_FORMULA_TOP_FIELD = re.compile(r"^  (?:url|sha256|version)\s")
_FORMULA_HOMEPAGE = re.compile(r"^  homepage\s")
_FORMULA_CLASS = re.compile(r"^class\s+\S+\s+<\s+Formula\b")


def macho_architectures(header: bytes) -> tuple[str, ...]:
    """The Homebrew architectures of a Mach-O executable header, or none for other bytes."""
    magic = header[:4]
    if magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe") and len(header) >= 16:
        cpu, _, kind = struct.unpack((">" if magic[0] == 0xFE else "<") + "III", header[4:16])
        return (_CPU[cpu],) if cpu in _CPU and kind == MH_EXECUTE else ()
    if magic == b"\xca\xfe\xba\xbe" and len(header) >= 8:
        # Java class files share this magic. Their version field reads as a large slice count.
        (count,) = struct.unpack(">I", header[4:8])
        if not 0 < count <= 8 or len(header) < 8 + 20 * count:
            return ()
        cpus = {struct.unpack(">I", header[8 + 20 * i : 12 + 20 * i])[0] for i in range(count)}
        return tuple(sorted(_CPU[cpu] for cpu in cpus if cpu in _CPU))
    return ()


def zip_app(path: Path) -> tuple[str, str, tuple[str, ...]]:
    """The one top-level app bundle of a zip file, its executable, and the architectures of it."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            tops = {name.split("/", 1)[0] for name in names}
            app = next(iter(tops)) if len(tops) == 1 else ""
            if not app.endswith(".app") or not any(name.startswith(f"{app}/") for name in names):
                return "", "", ()
            plist = archive.getinfo(f"{app}/Contents/Info.plist")
            if plist.file_size > MAX_PLIST:
                return "", "", ()
            executable = plistlib.loads(archive.read(plist)).get("CFBundleExecutable")
            if not isinstance(executable, str) or not executable or "/" in executable:
                return "", "", ()
            with archive.open(f"{app}/Contents/MacOS/{executable}") as stream:
                header = stream.read(4096)
    except (
        KeyError,
        zipfile.BadZipFile,
        plistlib.InvalidFileException,
        ValueError,
        NotImplementedError,
        RuntimeError,
    ):
        return "", "", ()
    return app, f"{app}/Contents/MacOS/{executable}", macho_architectures(header)


def _formula_class(name: str) -> str:
    """The Ruby class name Homebrew expects for a formula file stem."""
    return "".join(part[:1].upper() + part[1:] for part in re.split(r"[-_+.]+", name) if part)


def tar_formula(path: Path) -> tuple[str, str]:
    """Read and validate the single Formula/<name>.rb file from a .homebrew.tar.gz archive."""
    try:
        with tarfile.open(path, "r:gz") as archive:
            matches: list[tuple[str, tarfile.TarInfo]] = []
            for member in archive.getmembers():
                raw_name = member.name
                if raw_name.startswith("/") or "\\" in raw_name or ".." in raw_name.split("/"):
                    raise UnsupportedAsset(f"{path.name}: unsafe archive path {raw_name!r}")
                parts = tuple(part for part in raw_name.split("/") if part not in ("", "."))
                is_match = (
                    len(parts) == 2 and parts[0] == "Formula" and parts[1].endswith(".rb")
                ) or (len(parts) == 3 and parts[1] == "Formula" and parts[2].endswith(".rb"))
                if not is_match:
                    continue
                if member.issym() or member.islnk() or not member.isfile():
                    raise UnsupportedAsset(
                        f"{path.name}: formula entry {raw_name!r} is not a regular file"
                    )
                matches.append((parts[-1].removesuffix(".rb"), member))
            if len(matches) != 1:
                raise UnsupportedAsset(
                    f"{path.name}: expected exactly one Formula/<name>.rb file, found "
                    f"{len(matches)}"
                )
            name, member = matches[0]
            if member.size > MAX_FORMULA:
                raise UnsupportedAsset(
                    f"{path.name}: formula {member.name!r} exceeds {MAX_FORMULA} bytes"
                )
            stream = archive.extractfile(member)
            if stream is None:
                raise UnsupportedAsset(f"{path.name}: formula {member.name!r} cannot be read")
            raw = stream.read()
    except (tarfile.TarError, EOFError, OSError, zlib.error) as error:
        raise UnsupportedAsset(f"{path.name}: not a valid gzip tarball") from error
    if b"\x00" in raw:
        raise UnsupportedAsset(f"{path.name}: formula {member.name!r} contains NUL bytes")
    try:
        body = raw.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError as error:
        raise UnsupportedAsset(
            f"{path.name}: formula {member.name!r} is not valid UTF-8"
        ) from error
    if not mirror.valid(name, "0"):
        raise UnsupportedAsset(f"{path.name}: invalid formula name {name!r}")
    expected_class = _formula_class(name)
    if (
        re.search(rf"^class\s+{re.escape(expected_class)}\s+<\s+Formula\b", body, re.MULTILINE)
        is None
    ):
        raise UnsupportedAsset(
            f"{path.name}: formula {name!r} must declare class {expected_class} < Formula"
        )
    if re.search(r"^\s+def\s+install\b", body, re.MULTILINE) is None:
        raise UnsupportedAsset(f"{path.name}: formula {name!r} must define def install")
    return name, body


def token(filename: str, app: str = "") -> str:
    """The cask name: the app name, or the asset name before its operating system."""
    if app:
        return mirror.name(app.removesuffix(".app"))
    match = discovery.MACOS_BINARY.fullmatch(filename)
    return mirror.name(match[1]) if match else ""


def inspect(
    asset: VerifiedAsset, *, policy: FormatPolicy, runtime: Runtime, out: Path
) -> InspectedAsset:
    mirror.check(asset)
    filename = asset.source.filename
    if filename.endswith(".homebrew.tar.gz"):
        name, body = tar_formula(asset.local_path)
        tag, description, _ = discovery.release_details(asset.source, runtime)
        rel = version(tag)
        if not mirror.valid(name, rel):
            raise UnsupportedAsset(f"{filename}: no valid formula name or version")
        metadata: dict[str, JSONValue] = {"formula": body}
        if description:
            metadata["desc"] = description
        return InspectedAsset(
            asset, NativeIdentity("brew", name, "any", rel), metadata, {}, "unsigned"
        )
    app = ""
    if filename.endswith(".zip"):
        app, _, architectures = zip_app(asset.local_path)
        if not app:
            raise UnsupportedAsset(f"{filename}: not a zip file of one macOS app")
    else:
        with asset.local_path.open("rb") as stream:
            architectures = macho_architectures(stream.read(4096))
    if not architectures:
        raise UnsupportedAsset(f"{filename}: not a macOS executable")
    name = token(filename, app)
    tag, description, _ = discovery.release_details(asset.source, runtime)
    if not mirror.valid(name, version(tag)):
        raise UnsupportedAsset(f"{filename}: no valid cask name or version")
    architecture = architectures[0] if len(architectures) == 1 else "universal"
    if architecture not in policy.architectures:
        raise UnsupportedAsset(f"{filename}: unsupported architecture {architecture!r}")
    metadata = {"desc": description}
    if app:
        metadata["app"] = app
    return InspectedAsset(
        asset, NativeIdentity("brew", name, architecture, version(tag)), metadata, {}, "unsigned"
    )


def pair(items: Sequence[InspectedAsset]) -> tuple[list[InspectedAsset], list[InspectedAsset]]:
    """The assets to publish, and the bare binaries that an app of the same release replaces.

    An app and a bare binary of one tool have the same identity, so one cask installs the app and
    links the executable inside it as the command.
    """

    def identity(item: InspectedAsset) -> tuple[str, NativeIdentity]:
        return item.verified.source.repository, item.identity

    casks = [item for item in items if not is_formula(item)]
    apps = {identity(item) for item in casks if item.metadata.get("app")}
    dropped = [item for item in casks if not item.metadata.get("app") and identity(item) in apps]
    commands = {identity(item) for item in dropped}
    kept: list[InspectedAsset] = []
    for item in items:
        if item in dropped:
            continue
        if item.metadata.get("app") and identity(item) in commands:
            _, executable, _ = zip_app(item.verified.local_path)
            item = replace(item, metadata={**item.metadata, "binary": executable})
        kept.append(item)
    return kept, dropped


def _ruby(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("#", "\\#")
    return f'"{escaped}"'


def cask(items: Sequence[InspectedAsset]) -> str:
    """The cask text for the assets of one tool version."""
    first = items[0]
    name, release = first.identity.name, first.identity.version
    app = first.metadata.get("app")
    app = app if isinstance(app, str) else ""
    desc = first.metadata.get("desc")
    architectures = {item.identity.architecture: item for item in items}

    def source(item: InspectedAsset, indent: str) -> list[str]:
        url = f"{PUBLIC['brew'][1]}/{quote(mirror.key(item))}"
        return [f'{indent}sha256 "{item.verified.sha256}"', f"{indent}url {_ruby(url)}"]

    def binary(item: InspectedAsset, indent: str) -> str:
        return f"{indent}binary {_ruby(item.verified.source.filename)}, target: {_ruby(name)}"

    lines = [f"cask {_ruby(name)} do", f"  version {_ruby(release)}", ""]
    universal = architectures.get("universal")
    if universal is not None:
        lines += [*source(universal, "  ")]
    else:
        for architecture in ("arm", "intel"):
            item = architectures.get(architecture)
            if item is not None:
                lines += [
                    f"  on_{architecture} do",
                    *source(item, "    "),
                    *(["", binary(item, "    ")] if not app else []),
                    "  end",
                ]
    lines += ["", f"  name {_ruby(app.removesuffix('.app') if app else name)}"]
    if isinstance(desc, str) and desc:
        lines.append(f"  desc {_ruby(desc)}")
    lines.append(f"  homepage {_ruby(f'https://github.com/{first.verified.source.repository}')}")
    if universal is None and len(architectures) == 1:
        only = next(iter(architectures))
        lines += ["", f"  depends_on arch: :{'arm64' if only == 'arm' else 'intel'}"]
    if app:
        lines += ["", f"  app {_ruby(app)}"]
        command = first.metadata.get("binary")
        if isinstance(command, str):
            lines.append(f'  binary "#{{appdir}}/{_ruby(command)[1:-1]}", target: {_ruby(name)}')
    elif universal is not None:
        lines += ["", binary(universal, "  ")]
    target = f"{{{{appdir}}}}/{app}" if app else "{{staged_path}}"
    lines += [
        "",
        "  postflight_steps do",
        f'    run "/usr/bin/xattr", args: ["-dr", "com.apple.quarantine", {_ruby(target)}]',
        "  end",
        "end",
        "",
    ]
    return "\n".join(lines)


def is_formula(item: InspectedAsset) -> bool:
    """True when the inspected Homebrew asset is a formula tarball rather than a cask."""
    return isinstance(item.metadata.get("formula"), str)


def formula(item: InspectedAsset) -> str:
    """The formula text with top-level url, sha256, and version pointed at the mirrored asset."""
    body = item.metadata.get("formula")
    if not isinstance(body, str):
        raise mirror.MirrorFailure("Missing formula text")
    url = f"{PUBLIC['brew'][1]}/{quote(mirror.key(item))}"
    mirrored = [
        f"  url {_ruby(url)}",
        f'  sha256 "{item.verified.sha256}"',
        f"  version {_ruby(item.identity.version)}",
    ]
    stripped = [line for line in body.splitlines() if _FORMULA_TOP_FIELD.match(line) is None]
    anchor = next(
        (index for index, line in enumerate(stripped) if _FORMULA_HOMEPAGE.match(line)),
        None,
    )
    if anchor is None:
        anchor = next(
            (index for index, line in enumerate(stripped) if _FORMULA_CLASS.match(line)),
            None,
        )
    if anchor is None:
        raise mirror.MirrorFailure(f"Formula {item.identity.name!r} lacks a Formula class line")
    lines = [*stripped[: anchor + 1], *mirrored, *stripped[anchor + 1 :]]
    return "\n".join(lines) + "\n"


def formulae(history: Sequence[AdmittedAsset]) -> dict[str, str]:
    """One formula per tool, for the newest published version of each."""
    only = [item for item in history if is_formula(item.inspected)]
    result: dict[str, str] = {}
    for name, items in mirror.latest(only).items():
        if len(items) != 1:
            raise mirror.MirrorFailure(f"Formula {name} has {len(items)} assets for one version")
        result[name] = formula(items[0])
    return result


def casks(history: Sequence[AdmittedAsset]) -> dict[str, str]:
    """One cask per tool, for the newest published version of each."""
    only = [item for item in history if not is_formula(item.inspected)]
    return {name: cask(items) for name, items in mirror.latest(only).items()}


def readme(cask_names: Sequence[str], formula_names: Sequence[str] = ()) -> str:
    commands = "\n".join(
        [
            f"brew tap {TAP_NAME} {PUBLIC['brew'][1]}/{TAP}",
            f"brew trust {TAP_NAME}",
            *(f"brew install {TAP_NAME}/{name}" for name in formula_names),
            *(f"brew install --cask {TAP_NAME}/{name}" for name in cask_names),
        ]
    )
    return (
        "# Wimpy's World tap\n\n"
        "Homebrew formulae and casks for projects by Martin Wimpress.\n"
        f"See {PUBLIC['brew'][1]}/ for details.\n\n"
        "```sh\n"
        f"{commands}\n"
        "```\n"
    )


def files(history: Sequence[AdmittedAsset]) -> dict[str, str]:
    """The tap files: the README, one formula per formula tool, and one cask per cask tool."""
    formula_files = formulae(history)
    cask_files = casks(history)
    return {
        "README.md": readme(list(cask_files), list(formula_files)),
        **{f"Formula/{name}.rb": text for name, text in formula_files.items()},
        **{f"Casks/{name}.rb": text for name, text in cask_files.items()},
    }


def validate_retained(retained: RetainedFormat, *, policy: FormatPolicy, runtime: Runtime) -> None:
    if policy.format != "brew":
        raise mirror.MirrorFailure("Expected the Homebrew policy")
    mirror.validate_retained(retained, "brew", TAP)


def prepare(
    new: Sequence[AdmittedAsset],
    retained: RetainedFormat,
    *,
    policy: FormatPolicy,
    runtime: Runtime,
    signer: SigningSession,
    now: datetime,
    out: Path,
) -> PreparedFormat:
    """Copy new assets, then commit every formula and cask to the tap. Homebrew needs no signatures."""
    validate_retained(retained, policy=policy, runtime=runtime)
    return mirror.prepare(
        new,
        retained,
        form="brew",
        root=TAP,
        files=files,
        message="Update tap",
        runtime=runtime,
        now=now,
        out=out,
    )


def validate_prepared(prepared: PreparedFormat, *, policy: FormatPolicy, runtime: Runtime) -> None:
    mirror.validate_prepared(prepared, "brew", TAP)
