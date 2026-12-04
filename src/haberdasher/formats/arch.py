"""Qualified x86_64, aarch64, and any Arch publication with native metadata and signatures."""

from __future__ import annotations

import base64
import hashlib
import re
import shutil
import tarfile
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from haberdasher.admission import admit
from haberdasher.config import FormatPolicy
from haberdasher.core import (
    AdmittedAsset,
    InspectedAsset,
    JSONValue,
    NativeIdentity,
    ObjectRef,
    OutputObject,
    PreparedFormat,
    RetainedFormat,
    UnsupportedAsset,
    VerifiedAsset,
    safe_key,
    safe_path,
    sha256_file,
    stale_entries,
)
from haberdasher.runtime import Runtime
from haberdasher.signing import SigningSession

ARCHITECTURES = ("x86_64", "aarch64")
SUFFIXES = (".pkg.tar.zst", ".pkg.tar.xz")
REPOSITORY = "wimpysworld"
MAX_METADATA = 16 * 1024 * 1024
_PKGINFO_KEYS = frozenset(
    {
        "pkgname",
        "pkgbase",
        "pkgver",
        "pkgdesc",
        "url",
        "builddate",
        "packager",
        "size",
        "arch",
        "license",
        "replaces",
        "group",
        "conflict",
        "provides",
        "backup",
        "depend",
        "optdepend",
        "makedepend",
        "checkdepend",
        "xdata",
        "makepkgopt",
    }
)
_PKGINFO_LINE = re.compile(r"([a-z][a-z0-9_]*) = ?([^\r\n]*)")


class ArchFailure(ValueError):
    pass


def entries(architecture: str) -> tuple[str, ...]:
    """Return the ordered entry metadata keys of one pacman `$arch` repository."""
    if architecture not in ARCHITECTURES:
        raise ArchFailure("Unqualified Arch architecture")
    return tuple(
        f"{architecture}/{REPOSITORY}{suffix}"
        for kind in ("db", "files")
        for suffix in (f".{kind}.tar.gz", f".{kind}.tar.gz.sig", f".{kind}", f".{kind}.sig")
    )


def _run(runtime: Runtime, argv: Sequence[str], *, cwd: Path | None = None) -> bytes:
    result = runtime.run(argv, cwd=cwd)
    if result.returncode:
        raise ArchFailure(f"Arch command failed: {argv[0]}")
    return result.stdout


def _policy(policy: FormatPolicy) -> None:
    if policy.format != "arch" or not set(policy.architectures) <= set(ARCHITECTURES):
        raise ArchFailure("Only qualified x86_64 and aarch64 Arch placement is supported")


def _filename(identity: NativeIdentity, suffix: str = ".pkg.tar.zst") -> str:
    if (
        identity.format != "arch"
        or identity.architecture not in (*ARCHITECTURES, "any")
        or suffix not in SUFFIXES
        or re.fullmatch(r"[a-zA-Z0-9@_+][a-zA-Z0-9@_.+\-]*", identity.name) is None
        or re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9:.+_\-]*", identity.version) is None
        or identity.epoch != 0
        or identity.release
    ):
        raise ArchFailure("Invalid qualified Arch identity")
    return f"{identity.name}-{identity.version}-{identity.architecture}{suffix}"


def _suffix(filename: str) -> str:
    """Keep the upstream compression suffix, because pacman reads the file name from the index."""
    return next((suffix for suffix in SUFFIXES if filename.endswith(suffix)), SUFFIXES[0])


def _name(inspected: InspectedAsset) -> str:
    return _filename(inspected.identity, _suffix(inspected.verified.source.filename))


def _slots(architecture: str, policy: FormatPolicy) -> tuple[str, ...]:
    """Repository directories for a package. Pacman expects any packages in every `$arch`."""
    return policy.architectures if architecture == "any" else (architecture,)


def _keys(inspected: InspectedAsset, policy: FormatPolicy) -> tuple[str, ...]:
    name = _name(inspected)
    return tuple(f"{slot}/{name}" for slot in _slots(inspected.identity.architecture, policy))


def _active(
    heads: dict[tuple[str, str], AdmittedAsset], policy: FormatPolicy
) -> dict[str, dict[str, AdmittedAsset]]:
    """Map each repository directory to the newest package of each name that it indexes."""
    active: dict[str, dict[str, AdmittedAsset]] = {name: {} for name in policy.architectures}
    for (architecture, name), item in heads.items():
        for slot in _slots(architecture, policy):
            if name in active[slot]:
                raise ArchFailure(f"Arch package {name} is both any and {slot}")
            active[slot][name] = item
    return active


def _fields(record: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for block in record.strip().split("\n\n"):
        lines = block.splitlines()
        if len(lines) < 2 or re.fullmatch(r"%[A-Z0-9_]+%", lines[0]) is None or lines[0] in fields:
            raise ArchFailure("Invalid native Arch record")
        fields[lines[0]] = lines[1:]
    return fields


def _archives(directory: Path) -> dict[str, JSONValue]:
    archives: dict[str, dict[str, str]] = {}
    for kind in ("db", "files"):
        path = safe_path(directory, f"{REPOSITORY}.{kind}.tar.gz")
        records: dict[str, str] = {}
        total = 0
        try:
            with tarfile.open(path, "r:gz") as archive:
                for index, member in enumerate(archive):
                    if index >= 100_000:
                        raise ArchFailure("Too many Arch metadata members")
                    name = safe_key(member.name.rstrip("/"))
                    if member.isdir():
                        continue
                    if (
                        not member.isfile()
                        or name in records
                        or len(name.split("/")) != 2
                        or name.split("/")[1] not in {"desc", "files"}
                        or member.size > MAX_METADATA
                    ):
                        raise ArchFailure("Unsafe Arch metadata member")
                    total += member.size
                    if total > MAX_METADATA:
                        raise ArchFailure("Arch metadata exceeds the size limit")
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise ArchFailure("Missing Arch metadata member")
                    records[name] = stream.read(MAX_METADATA + 1).decode("utf-8")
        except (tarfile.TarError, UnicodeError, OSError) as error:
            raise ArchFailure("Cannot read complete Arch archives") from error
        archives[kind] = records
    db, files = archives["db"], archives["files"]
    if not db or any(not key.endswith("/desc") for key in db):
        raise ArchFailure("Incomplete Arch database records")
    if set(files) != set(db) | {key.removesuffix("desc") + "files" for key in db}:
        raise ArchFailure("Database and files records differ")
    result: dict[str, JSONValue] = {}
    for key, desc in db.items():
        if files[key] != desc:
            raise ArchFailure("Database and files descriptions differ")
        fields = _fields(desc)
        names = fields.get("%NAME%", [])
        if len(names) != 1 or names[0] in result:
            raise ArchFailure("Duplicate or missing native package name")
        result[names[0]] = {"desc": desc, "files": files[key.removesuffix("desc") + "files"]}
    return result


def _mapping(value: JSONValue) -> dict[str, JSONValue]:
    if not isinstance(value, dict):
        raise ArchFailure("Missing Arch state mapping")
    return value


def _string(value: JSONValue) -> str:
    if not isinstance(value, str) or not value:
        raise ArchFailure("Missing Arch state string")
    return value


def _validate_pkginfo(runtime: Runtime, package: Path, identity: NativeIdentity) -> None:
    """Validate .PKGINFO keys before repo-add parses them with Bash `declare`."""
    members = _run(runtime, ["bsdtar", "-tf", str(package)]).splitlines()
    if [member for member in members if member in {b".PKGINFO", b"./.PKGINFO"}] != [b".PKGINFO"]:
        raise ArchFailure("Arch package must contain exactly one .PKGINFO member")
    raw = _run(runtime, ["bsdtar", "-xOqf", str(package), ".PKGINFO"])
    if not raw or len(raw) > MAX_METADATA or b"\0" in raw or b"\r" in raw:
        raise ArchFailure("Invalid Arch .PKGINFO metadata")
    try:
        content = raw.decode("utf-8")
    except UnicodeError as error:
        raise ArchFailure("Arch .PKGINFO is not valid UTF-8") from error
    scalars: dict[str, list[str]] = {"pkgname": [], "pkgver": [], "arch": []}
    for line in content.splitlines():
        if line.startswith("#"):
            continue
        match = _PKGINFO_LINE.fullmatch(line)
        if match is None or match[1] not in _PKGINFO_KEYS:
            raise ArchFailure("Unsafe Arch .PKGINFO entry")
        if match[1] in scalars:
            scalars[match[1]].append(match[2])
    if (
        scalars["pkgname"] != [identity.name]
        or scalars["pkgver"] != [identity.version]
        or scalars["arch"] != [identity.architecture]
    ):
        raise ArchFailure("Arch .PKGINFO identity disagrees with pacman metadata")


def inspect(
    asset: VerifiedAsset, *, policy: FormatPolicy, runtime: Runtime, out: Path
) -> InspectedAsset:
    _policy(policy)
    if sha256_file(asset.local_path) != (asset.sha256, asset.size):
        raise ArchFailure("Source checksum changed before inspection")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name in ("root", "db"):
        (out / name).mkdir(mode=0o700)
    command = [
        "pacman",
        "--config",
        "/dev/null",
        "--root",
        str(out / "root"),
        "--dbpath",
        str(out / "db"),
    ]
    identity_fields = _run(runtime, [*command, "-Qp", str(asset.local_path)]).decode().split()
    info = _run(runtime, [*command, "-Qip", str(asset.local_path)]).decode()
    architectures = re.findall(r"^Architecture\s*:\s*(\S+)\s*$", info, re.MULTILINE)
    if len(identity_fields) != 2 or len(architectures) != 1:
        raise ArchFailure("Package lacks qualified Arch metadata")
    if architectures[0] not in (*policy.architectures, "any"):
        raise UnsupportedAsset(
            f"{asset.source.filename}: unsupported Arch architecture {architectures[0]!r}"
        )
    identity = NativeIdentity("arch", identity_fields[0], architectures[0], identity_fields[1])
    package = safe_path(out, _filename(identity, _suffix(asset.source.filename)))
    shutil.copyfile(asset.local_path, package)
    _validate_pkginfo(runtime, package, identity)
    _run(runtime, ["repo-add", str(out / f"{REPOSITORY}.db.tar.gz"), str(package)], cwd=out)
    records = _archives(out)
    if set(records) != {identity.name}:
        raise ArchFailure("Native inspection did not produce exactly one record")
    metadata = _mapping(records[identity.name])
    fields = _fields(_string(metadata.get("desc")))
    if fields.get("%VERSION%") != [identity.version] or fields.get("%ARCH%") != [
        identity.architecture
    ]:
        raise ArchFailure("Native identity and index disagree")
    return InspectedAsset(
        asset,
        identity,
        metadata,
        {
            "dependencies": list(fields.get("%DEPENDS%", [])),
            "files": _string(metadata.get("files")),
        },
        "unsigned",
    )


def compare(left: NativeIdentity, right: NativeIdentity, *, runtime: Runtime) -> int | None:
    if (left.format, left.name, left.architecture) != (
        right.format,
        right.name,
        right.architecture,
    ):
        return None
    _filename(left)
    _filename(right)
    value = _run(runtime, ["vercmp", left.version, right.version]).strip()
    if value not in {b"-1", b"0", b"1"}:
        raise ArchFailure("Invalid native version comparison")
    return int(value)


def _verify(
    runtime: Runtime, source: Path, signature: Path, public: Path, fingerprint: str
) -> None:
    for path in (source, signature, public):
        if sha256_file(path)[1] == 0:
            raise ArchFailure("Missing or empty signature input")
    status = _run(
        runtime,
        [
            "gpgv",
            "--homedir",
            str(runtime.root / "gnupg"),
            "--keyring",
            str(public),
            "--status-fd",
            "1",
            str(signature),
            str(source),
        ],
    )
    signatures = [
        line.split() for line in status.splitlines() if line.startswith(b"[GNUPG:] VALIDSIG ")
    ]
    if (
        len(signatures) != 1
        or len(signatures[0]) < 12
        or signatures[0][2] != fingerprint.encode()
        or signatures[0][8:10] != [b"1", b"8"]
        or signatures[0][11] != fingerprint.encode()
    ):
        raise ArchFailure("Expected a SHA256 signature by the Haberdasher signing primary")


def _heads(
    history: Sequence[AdmittedAsset], runtime: Runtime
) -> dict[tuple[str, str], AdmittedAsset]:
    heads: dict[tuple[str, str], AdmittedAsset] = {}
    for item in history:
        identity = item.inspected.identity
        slot = identity.architecture, identity.name
        previous = heads.get(slot)
        if previous is None or compare(identity, previous.inspected.identity, runtime=runtime) == 1:
            heads[slot] = item
    return heads


def validate_retained(retained: RetainedFormat, *, policy: FormatPolicy, runtime: Runtime) -> None:
    _policy(policy)
    if retained.format != "arch":
        raise ArchFailure("Wrong retained format")
    if not retained.accepted_history:
        if retained.active_identities or retained.metadata or retained.objects:
            raise ArchFailure("Incomplete retained Arch state")
        return
    paths = _mapping(retained.metadata.get("paths"))
    records = _mapping(retained.metadata.get("records"))
    public = Path(_string(retained.metadata.get("public_key")))
    fingerprint = _string(retained.metadata.get("fingerprint"))
    if re.fullmatch(r"[A-F0-9]{40}", fingerprint) is None:
        raise ArchFailure("Invalid retained fingerprint")
    if any(
        item.inspected.identity.architecture not in (*policy.architectures, "any")
        for item in retained.accepted_history
    ):
        raise ArchFailure("Retained Arch architecture is not qualified by policy")
    architectures = sorted(
        {
            slot
            for item in retained.accepted_history
            for slot in _slots(item.inspected.identity.architecture, policy)
        }
    )
    refs = {ref.key: ref for ref in retained.objects}
    all_entries = [key for architecture in architectures for key in entries(architecture)]
    if (
        len(refs) != len(retained.objects)
        or set(paths) != set(all_entries)
        or set(records) != set(architectures)
    ):
        raise ArchFailure("Incomplete retained object references")
    stale = stale_entries(retained)
    for key in all_entries:
        path = Path(_string(paths[key]))
        ref = refs.get(key)
        if (
            ref is None
            or ref.object_class != "entry"
            or (key not in stale and sha256_file(path) != (ref.sha256, ref.size))
        ):
            raise ArchFailure("Retained metadata bytes changed")
    for architecture in architectures:
        for kind in ("db", "files"):
            key = f"{architecture}/{REPOSITORY}.{kind}"
            if (
                refs[key].sha256 != refs[key + ".tar.gz"].sha256
                or refs[key + ".sig"].sha256 != refs[key + ".tar.gz.sig"].sha256
            ):
                raise ArchFailure("Published aliases differ from archive bytes")
        # The prepared state rebuilds an architecture with a stale entry from its records.
        if stale & set(entries(architecture)):
            continue
        for kind in ("db", "files"):
            key = f"{architecture}/{REPOSITORY}.{kind}"
            archive = Path(_string(paths[key + ".tar.gz"]))
            signature = Path(_string(paths[key + ".tar.gz.sig"]))
            _verify(runtime, archive, signature, public, fingerprint)
        directory = Path(_string(paths[entries(architecture)[0]])).parent
        if _archives(directory) != records[architecture]:
            raise ArchFailure("Retained complete records differ from native archives")
    history: list[AdmittedAsset] = []
    for item in retained.accepted_history:
        accepted = admit(item.inspected, history, compare=compare, policy=policy, runtime=runtime)
        if (
            accepted.history_key != item.history_key
            or accepted.transformation_policy != item.transformation_policy
        ):
            raise ArchFailure("Invalid retained admission")
        if any(prior.history_key == item.history_key for prior in history):
            raise ArchFailure("Duplicate retained admission")
        history.append(item)
        source = item.inspected.verified
        for key in _keys(item.inspected, policy):
            package = refs.get(key)
            signature = refs.get(key + ".sig")
            if (
                package is None
                or package.object_class != "package"
                or (package.sha256, package.size) != (source.sha256, source.size)
                or item.published_sha256 != source.sha256
                or signature is None
                or signature.object_class != "dependency"
                or not signature.size
            ):
                raise ArchFailure("Missing historical package or signature reference")
    heads = _heads(history, runtime)
    active = _active(heads, policy)
    if (
        any(
            set(_mapping(records[architecture])) != set(active[architecture])
            for architecture in architectures
        )
        or set(retained.active_identities) != {item.inspected.identity for item in heads.values()}
        or len(retained.active_identities) != len(heads)
    ):
        raise ArchFailure("Active Arch identities differ from accepted history")
    expected_keys = set(all_entries)
    for item in history:
        for key in _keys(item.inspected, policy):
            expected_keys.update((key, key + ".sig"))
    if set(refs) != expected_keys:
        raise ArchFailure("Unexpected retained Arch objects")
    for architecture in architectures:
        for name, item in active[architecture].items():
            record = _mapping(_mapping(records[architecture])[name])
            fields = _fields(_string(record.get("desc")))
            embedded = fields.pop("%PGPSIG%", [])
            if len(embedded) != 1:
                raise ArchFailure("Missing embedded package signature")
            try:
                signature_bytes = base64.b64decode(embedded[0], validate=True)
            except ValueError as error:
                raise ArchFailure("Invalid embedded package signature") from error
            ref = refs[f"{architecture}/{_name(item.inspected)}.sig"]
            if (hashlib.sha256(signature_bytes).hexdigest(), len(signature_bytes)) != (
                ref.sha256,
                ref.size,
            ):
                raise ArchFailure("Embedded signature differs from the accepted signature")
            if (
                fields != _fields(_string(item.inspected.metadata.get("desc")))
                or record.get("files") != item.inspected.metadata.get("files")
                or fields.get("%SHA256SUM%") != [item.inspected.verified.sha256]
                or fields.get("%FILENAME%") != [_name(item.inspected)]
            ):
                raise ArchFailure("Native records lost accepted metadata")


def _seed(directory: Path, records: dict[str, JSONValue], runtime: Runtime) -> None:
    """Write the database and files archives of retained records, as repo-add lays them out."""
    content = directory / "seed"
    for kind in ("db", "files"):
        for name, value in records.items():
            record = _mapping(value)
            desc = _string(record.get("desc"))
            entry = safe_path(content, f"{name}-{_fields(desc)['%VERSION%'][0]}")
            entry.mkdir(mode=0o700, parents=True, exist_ok=True)
            (entry / "desc").write_text(desc)
            if kind == "files":
                (entry / "files").write_text(_string(record.get("files")))
        archive = directory / f"{REPOSITORY}.{kind}.tar.gz"
        members = sorted(path.name for path in content.iterdir())
        _run(runtime, ["tar", "-czf", str(archive), "-C", str(content), *members])
    shutil.rmtree(content)


def _ref(path: Path, key: str, category: str) -> ObjectRef:
    digest, size = sha256_file(path)
    return ObjectRef(
        "arch",
        key,
        category,
        size,
        digest,
        "application/octet-stream",
        "no-cache" if category == "entry" else "public, max-age=31536000, immutable",
    )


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
    validate_retained(retained, policy=policy, runtime=runtime)
    history = list(retained.accepted_history)
    additions: list[AdmittedAsset] = []
    for item in new:
        accepted = admit(item.inspected, history, compare=compare, policy=policy, runtime=runtime)
        if accepted.history_key != item.history_key or item.transformation_policy != "preserve":
            raise ArchFailure("Arch input was not admitted under the preserve policy")
        if any(prior.history_key == accepted.history_key for prior in history):
            continue
        accepted = replace(accepted, published_sha256=accepted.inspected.verified.sha256)
        history.append(accepted)
        additions.append(accepted)
    stale = stale_entries(retained)
    if not additions and not stale:
        return PreparedFormat("arch", retained, (), retained.objects)
    changed = sorted(
        {
            slot
            for item in additions
            for slot in _slots(item.inspected.identity.architecture, policy)
        }
        | {key.split("/", 1)[0] for key in stale}
    )
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    for architecture in changed:
        (out / architecture).mkdir(mode=0o700)
    public = out / "public.gpg"
    exported = _run(
        runtime,
        [
            "gpg",
            "--no-options",
            "--homedir",
            str(signer.gnupghome),
            "--batch",
            "--export",
            signer.fingerprint,
        ],
    )
    public.write_bytes(exported)
    refs = {ref.key: ref for ref in retained.objects}
    outputs: list[OutputObject] = []
    paths: dict[str, JSONValue] = {}
    records: dict[str, JSONValue] = {}
    etags = _mapping(retained.metadata.get("etags", {}))

    def output(path: Path, key: str, category: str) -> None:
        previous = refs.get(key)
        ref = _ref(path, key, category)
        etag = _string(etags.get(key)) if previous is not None else None
        outputs.append(
            OutputObject(ref, path, "replace" if previous else "create", etag, len(outputs))
        )
        refs[key] = ref
        if category == "entry":
            paths[key] = str(path)

    if retained.accepted_history:
        if retained.metadata.get("fingerprint") != signer.fingerprint:
            raise ArchFailure("Arch signing identity changed")
        old_paths = _mapping(retained.metadata.get("paths"))
        old_records = _mapping(retained.metadata.get("records"))
        for architecture, value in old_records.items():
            if architecture not in changed:
                records[architecture] = value
                for key in entries(architecture):
                    paths[key] = old_paths[key]
                continue
            _seed(out / architecture, _mapping(value), runtime)
    for item in additions:
        asset = item.inspected.verified
        if sha256_file(asset.local_path) != (asset.sha256, asset.size):
            raise ArchFailure("Source checksum changed before preparation")
        first: Path | None = None
        for key in _keys(item.inspected, policy):
            package = safe_path(out, key)
            shutil.copyfile(asset.local_path, package)
            signature = package.with_name(package.name + ".sig")
            if first is None:
                signer.sign_file(package, signature, armour=False)
                first = signature
            else:
                shutil.copyfile(first, signature)
            _verify(runtime, package, signature, public, signer.fingerprint)
            if sha256_file(package) != (asset.sha256, asset.size):
                raise ArchFailure("Package signing changed source bytes")
            output(package, key, "package")
            output(signature, key + ".sig", "dependency")
    heads = _heads(history, runtime)
    active = _active(heads, policy)
    for architecture in changed:
        directory = out / architecture
        active_new = [
            (directory / _name(item.inspected), item.inspected.identity)
            for item in additions
            if active[architecture].get(item.inspected.identity.name) == item
        ]
        if active_new:
            for path, identity in active_new:
                _validate_pkginfo(runtime, path, identity)
            _run(
                runtime,
                [
                    "env",
                    f"GNUPGHOME={signer.gnupghome}",
                    "repo-add",
                    "--include-sigs",
                    "--sign",
                    "--key",
                    signer.fingerprint + "!",
                    str(directory / f"{REPOSITORY}.db.tar.gz"),
                    *(str(path) for path, _ in active_new),
                ],
                cwd=directory,
            )
        else:
            for kind in ("db", "files"):
                archive = directory / f"{REPOSITORY}.{kind}.tar.gz"
                signer.sign_file(archive, archive.with_name(archive.name + ".sig"), armour=False)
        for kind in ("db", "files"):
            name = f"{REPOSITORY}.{kind}"
            archive = directory / (name + ".tar.gz")
            signature = directory / (name + ".tar.gz.sig")
            _verify(runtime, archive, signature, public, signer.fingerprint)
            for suffix in ("", ".sig"):
                alias = directory / (name + suffix)
                if alias.is_symlink():
                    alias.unlink()
                alias.write_bytes((directory / (name + ".tar.gz" + suffix)).read_bytes())
            for suffix in (".tar.gz", ".tar.gz.sig", "", ".sig"):
                output(directory / (name + suffix), f"{architecture}/{name}{suffix}", "entry")
        records[architecture] = _archives(directory)
    state = RetainedFormat(
        "arch",
        tuple(history),
        tuple(heads[slot].inspected.identity for slot in sorted(heads)),
        {
            "paths": paths,
            "records": records,
            "public_key": str(public),
            "fingerprint": signer.fingerprint,
        },
        tuple(refs[key] for key in sorted(refs)),
    )
    prepared = PreparedFormat("arch", state, tuple(outputs), state.objects)
    validate_prepared(prepared, policy=policy, runtime=runtime)
    return prepared


def validate_prepared(prepared: PreparedFormat, *, policy: FormatPolicy, runtime: Runtime) -> None:
    if prepared.format != "arch":
        raise ArchFailure("Invalid prepared Arch state")
    validate_retained(prepared.retained, policy=policy, runtime=runtime)
    if prepared.referenced_objects != prepared.retained.objects:
        raise ArchFailure("Prepared references differ from retained state")
    refs = {ref.key: ref for ref in prepared.referenced_objects}
    entry_keys: list[str] = []
    public_value = prepared.retained.metadata.get("public_key")
    for ordinal, output in enumerate(prepared.outputs):
        if (
            output.ordinal != ordinal
            or refs.get(output.ref.key) != output.ref
            or sha256_file(output.local_path) != (output.ref.sha256, output.ref.size)
        ):
            raise ArchFailure("Prepared Arch output changed")
        if output.ref.object_class == "entry":
            entry_keys.append(output.ref.key)
        elif entry_keys:
            raise ArchFailure("Package dependencies must precede entries")
        if output.ref.object_class == "package":
            signatures = [
                item for item in prepared.outputs if item.ref.key == output.ref.key + ".sig"
            ]
            if len(signatures) != 1:
                raise ArchFailure("Missing prepared package signature")
            _verify(
                runtime,
                output.local_path,
                signatures[0].local_path,
                Path(_string(public_value)),
                _string(prepared.retained.metadata.get("fingerprint")),
            )
    changed = sorted({output.ref.key.split("/", 1)[0] for output in prepared.outputs})
    if entry_keys != [key for architecture in changed for key in entries(architecture)]:
        raise ArchFailure("Incomplete or reordered prepared Arch entries")
