from pathlib import Path

import pytest
import yaml

from haberdasher.config import (
    MAX_BYTES,
    PUBLIC,
    Config,
    FormatPolicy,
    StoragePolicy,
    load_config,
)


def document(tmp_path: Path, value: str) -> Path:
    path = tmp_path / "input.yaml"
    path.write_text(value)
    return path


def test_existing_config_is_sources_list_and_settings_are_code_defaults() -> None:
    config = load_config(Path("haberdasher.yaml"))
    parsed = yaml.safe_load(Path("haberdasher.yaml").read_text())
    assert isinstance(parsed, dict)
    assert list(config.sources) == parsed["sources"]
    assert "wimpysworld/tailor" in config.sources
    assert PUBLIC == {
        "apt": ("haberdasher-apt", "https://apt.wimpys.world"),
        "rpm": ("haberdasher-rpm", "https://rpm.wimpys.world"),
        "arch": ("haberdasher-pkg", "https://pkg.wimpys.world"),
        "apk": ("haberdasher-apk", "https://apk.wimpys.world"),
        "flatpak": ("haberdasher-flatpak", "https://flatpak.wimpys.world"),
        "brew": ("haberdasher-brew", "https://brew.wimpys.world"),
        "scoop": ("haberdasher-scoop", "https://scoop.wimpys.world"),
        "nix": ("haberdasher-nix", "https://nix.wimpys.world"),
    }
    StoragePolicy("r2", {name: bucket for name, (bucket, _) in PUBLIC.items()})


@pytest.mark.parametrize(
    "value",
    [
        "sources:\n  - wimpysworld/tailor\n  - example/other\n",
        "sources: [wimpysworld/tailor, example/other]\n",
    ],
)
def test_sources_list_is_the_whole_configuration(tmp_path: Path, value: str) -> None:
    config = load_config(document(tmp_path, value))
    assert config.sources == ("wimpysworld/tailor", "example/other")


@pytest.mark.parametrize("key", ["formats", "storage", "cosign", "trust", "HD_SIGNING_KEY"])
def test_unknown_key_is_one_clear_line(tmp_path: Path, key: str) -> None:
    with pytest.raises(ValueError) as error:
        load_config(document(tmp_path, f"sources: [owner/repo]\n{key}: {{}}\n"))
    message = str(error.value)
    assert message == (
        f"Unknown key '{key}' in input.yaml. Only 'sources' is allowed, "
        "for example sources: [owner/repo]"
    )
    assert "\n" not in message


@pytest.mark.parametrize(
    "value",
    [
        "",
        "null",
        "[]",
        "sources: wrong",
        "sources: [true]",
        "sources: [yes]",
        "sources: [123]",
        "sources: [owner/repo, owner/repo]",
        "sources: [Owner/Repo, owner/repo]",
        "sources: [owner/../repo]",
        "sources: [owner/..]",
        "sources: []",
        "sources: [owner/repo]\nsources: [other/repo]",
        "sources: &s [owner/repo]\nother: *s",
        "sources: [owner/repo]\n<<: {}",
        "sources: !!python/object:os.system {}",
        "sources: [owner/repo]\n---\nsources: [other/repo]",
        "{true: value}",
        "{? [complex, key]: value}",
        "sources: [{repository: owner/repo, unknown: true}]",
    ],
)
def test_reject_configuration(tmp_path: Path, value: str) -> None:
    with pytest.raises(ValueError):
        load_config(document(tmp_path, value))


@pytest.mark.parametrize(
    "value",
    [
        "#" * (MAX_BYTES + 1),
        "sources: " + "[" * 33 + "owner/repo" + "]" * 33,
        "sources: [" + ",".join("owner/repo" for _ in range(10_001)) + "]",
    ],
)
def test_resource_bounds(tmp_path: Path, value: str) -> None:
    with pytest.raises(ValueError, match="exceeds"):
        load_config(document(tmp_path, value))


def test_duplicate_nested_keys(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unique"):
        load_config(
            document(
                tmp_path, "sources: [owner/repo]\nformats: {apt: {suite: stable, suite: testing}}"
            )
        )


@pytest.mark.parametrize(
    ("apt", "rpm"),
    [
        ("/tmp/public", "/tmp/public"),
        ("/tmp/public/rpm", "/tmp/public"),
        ("/tmp/apt", "/tmp/apt/public"),
        ("relative", "/tmp/public"),
    ],
)
def test_reject_local_storage(apt: str, rpm: str) -> None:
    with pytest.raises(ValueError):
        StoragePolicy("local", {"apt": apt, "rpm": rpm})


def test_direct_policy_validation() -> None:
    with pytest.raises(ValueError):
        FormatPolicy("apt", architectures=("../escape",))
    with pytest.raises(ValueError):
        Config(("owner/repo", "OWNER/REPO"))
