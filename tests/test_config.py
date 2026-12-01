from __future__ import annotations

from pathlib import Path

import pytest

from assayly.config import ConfigError, build_config, load_config_file


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "assayly.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_yaml_values_merge_with_overrides(tmp_path: Path) -> None:
    values = load_config_file(
        _write(
            tmp_path, "tenant_id: acme\nproject: shop\ndisabled_checks: [a]\nallow_network: true\n"
        )
    )

    config = build_config(
        values,
        {"target": tmp_path, "output_dir": tmp_path / "o", "project": "cli", "tenant_id": None},
    )

    assert config.tenant_id == "acme"
    assert config.project == "cli"
    assert config.disabled_checks == ["a"]
    assert config.allow_network is True
    assert config.resolved_target_name == tmp_path.name


def test_network_is_off_by_default(tmp_path: Path) -> None:
    config = build_config({}, {"target": tmp_path, "output_dir": tmp_path})

    assert config.allow_network is False
    assert config.enabled_checks is None


def test_empty_file_is_an_empty_config(tmp_path: Path) -> None:
    assert load_config_file(_write(tmp_path, "")) == {}


@pytest.mark.parametrize("text", ["- a\n- b\n", "key: [unclosed\n"])
def test_malformed_files_raise_config_error(tmp_path: Path, text: str) -> None:
    with pytest.raises(ConfigError):
        load_config_file(_write(tmp_path, text))


def test_missing_file_raises_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load_config_file(tmp_path / "missing.yaml")


def test_unknown_keys_raise_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        build_config({"typo_key": 1}, {"target": tmp_path, "output_dir": tmp_path})


def test_relative_paths_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="absolute"):
        build_config({}, {"target": Path("rel"), "output_dir": tmp_path})


def test_non_utf8_file_raises_config_error(tmp_path: Path) -> None:
    path = tmp_path / "latin.yaml"
    path.write_bytes(b"project: caf\xe9\n")

    with pytest.raises(ConfigError, match="cannot read"):
        load_config_file(path)


@pytest.mark.parametrize("tenant", ["acme corp", "../x", "NUL", ""])
def test_unsafe_tenant_ids_are_rejected(tmp_path: Path, tenant: str) -> None:
    with pytest.raises(ConfigError, match="tenant_id"):
        build_config({}, {"target": tmp_path, "output_dir": tmp_path, "tenant_id": tenant})


def test_yaml_errors_never_show_the_offending_line(tmp_path: Path) -> None:
    secret = "yaml-" + "secret-" + "6620"
    path = tmp_path / "assayly.yaml"
    path.write_text(f"promptfoo:\n  headers: {{Authorization: Bearer {secret}\n", encoding="utf-8")

    with pytest.raises(ConfigError) as caught:
        load_config_file(path)

    assert secret not in str(caught.value)
    assert "line" in str(caught.value)
    assert caught.value.__cause__ is None  # a chained parser error would print the line
    assert caught.value.__suppress_context__
