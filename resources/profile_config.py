# SPDX-FileCopyrightText: Copyright 2025 Siemens AG
# SPDX-License-Identifier: Apache-2.0

"""Load and activate a validated CMP profile once per test or Mock CA process."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, fields
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"
DEFAULT_PROFILE_FILE = CONFIG_DIR / "YamlVariables.yaml"
PROFILES = {
    "cmp": DEFAULT_PROFILE_FILE,
    "lwcmp": CONFIG_DIR / "cmp-profile-lwcmp.yaml",
    "gppcmp": CONFIG_DIR / "cmp-profile-gppcmp.yaml",
    "ertmscmp": CONFIG_DIR / "cmp-profile-ertmscmp.yaml",
    "custom": CONFIG_DIR / "cmp-profile-custom.yaml",
}
_PROFILE_KEY = "CMP_PROFILE_SETTINGS"
# "absent": RFC 9483 section 3.1, the first message of a transaction MUST NOT carry a recipNonce.
# "zero": TS 33.310 sections 9.5.3 and 10.3.1.3, the sender SHOULD set it to 0 and the recipient SHALL disregard it.
FIRST_MSG_RECIP_NONCE_RULES = ("absent", "zero")


@dataclass(frozen=True)
class CMPProfile:
    """Header sizes in bytes and optional overrides for existing deployment policy.

    ``nonce_size`` is the generated length. Request-side exact-size checks allow
    the inclusive range ``nonce_size`` to ``max_nonce_size`` if a maximum is set.
    Response minimum-length checks keep accepting longer nonces unless an upper
    bound is configured. A null policy flag preserves the consumer's defaults.
    ``tx_id_size`` is the generated transactionID length; received IDs must match it
    exactly, unless ``min_tx_id_size`` is set, which accepts any length of at least that.
    ``first_msg_recip_nonce`` is the rule for the recipNonce of a transaction's first
    message: ``absent`` omits it and makes a recipient reject it, ``zero`` sends
    ``nonce_size`` zero bytes and makes a recipient disregard whatever value arrives.
    ``implicit_confirm`` overrides ``ALLOW_IMPLICIT_CONFIRM``; ``false`` makes tests
    confirm every certificate with certConf. ``excluded_tags`` lists Robot tags of
    features outside the profile; tests carrying one are skipped.
    """

    name: str
    nonce_size: int
    tx_id_size: int
    max_nonce_size: int | None = None
    min_nonce_sec: int | None = None
    min_tx_id_size: int | None = None
    first_msg_recip_nonce: str = "absent"
    datatracker_url: str | None = None
    lightweight: bool | None = None
    enforce_rfc9481: bool | None = None
    implicit_confirm: bool | None = None
    excluded_tags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Reject wrong types, missing values, and inconsistent size ranges."""
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("name must be a non-empty string")
        if self.datatracker_url is not None and not isinstance(self.datatracker_url, str):
            raise ValueError("datatracker_url must be a string or null")
        if self.first_msg_recip_nonce not in FIRST_MSG_RECIP_NONCE_RULES:
            raise ValueError(f"first_msg_recip_nonce must be one of: {', '.join(FIRST_MSG_RECIP_NONCE_RULES)}")
        for field in ("nonce_size", "tx_id_size", "max_nonce_size", "min_nonce_sec", "min_tx_id_size"):
            value = getattr(self, field)
            if value is None and field in ("max_nonce_size", "min_nonce_sec", "min_tx_id_size"):
                continue
            if type(value) is not int or value < 1:
                raise ValueError(f"{field} must be a positive integer in bytes")
        for field in ("lightweight", "enforce_rfc9481", "implicit_confirm"):
            value = getattr(self, field)
            if value is not None and not isinstance(value, bool):
                raise ValueError(f"{field} must be a boolean or null")
        tags = self.excluded_tags
        if not isinstance(tags, (list, tuple)) or not all(isinstance(tag, str) and tag.strip() for tag in tags):
            raise ValueError("excluded_tags must be a list of non-empty strings")
        object.__setattr__(self, "excluded_tags", tuple(tags))
        if self.max_nonce_size is not None and self.nonce_size > self.max_nonce_size:
            raise ValueError("max_nonce_size must be greater than or equal to nonce_size")
        if self.min_nonce_sec is not None and self.nonce_size < self.min_nonce_sec:
            raise ValueError("nonce_size must be greater than or equal to min_nonce_sec")
        if self.min_tx_id_size is not None and self.tx_id_size < self.min_tx_id_size:
            raise ValueError("tx_id_size must be greater than or equal to min_tx_id_size")

    def allows_nonce_length(self, length: int) -> bool:
        """Check a nonce field that uses the profile's exact size or configured range."""
        return self.nonce_size <= length <= (self.max_nonce_size or self.nonce_size)

    def allows_tx_id_length(self, length: int) -> bool:
        """Check a transactionID that must be exactly ``tx_id_size`` or, if set, at least ``min_tx_id_size``."""
        return length == self.tx_id_size if self.min_tx_id_size is None else length >= self.min_tx_id_size

    @property
    def tx_id_rule(self) -> str:
        """Describe the accepted transactionID length for error messages."""
        if self.min_tx_id_size is None:
            return f"{self.tx_id_size} bytes"
        return f"at least {self.min_tx_id_size} bytes"

    @property
    def first_msg_recip_nonce_value(self) -> bytes | None:
        """The recipNonce a first message carries by default, or ``None`` if the field is omitted."""
        return bytes(self.nonce_size) if self.first_msg_recip_nonce == "zero" else None

    @property
    def rejects_first_msg_recip_nonce(self) -> bool:
        """Whether a recipient must reject a recipNonce in a transaction's first message."""
        return self.first_msg_recip_nonce == "absent"

    def excluded_test_tags(self, test_tags: Iterable[str]) -> list[str]:
        """Return the test's tags that match an ``excluded_tags`` entry.

        Tags compare like Robot tags: case, spaces and underscores are ignored, and ``*`` and
        ``?`` are wildcards, so ``batch-inner-*`` matches ``batch-inner-ir``.
        """
        patterns = [_normalize_tag(tag) for tag in self.excluded_tags]
        return [tag for tag in test_tags if any(fnmatchcase(_normalize_tag(tag), pat) for pat in patterns)]


def _normalize_tag(tag: str) -> str:
    return "".join(tag.split()).replace("_", "").lower()


class _ProfileLoader(yaml.SafeLoader):
    """Reject duplicate fields instead of silently choosing a value."""

    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise ValueError("profile keys must be strings")
            if key in seen:
                raise ValueError(f"duplicate key {key!r}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


_active_profile: CMPProfile | None = None


def resolve_profile_file(name: str | None = None, profile_file: str | Path | None = None) -> Path:
    """Resolve a named preset or explicit filename, never both."""
    if name is not None and profile_file is not None:
        raise ValueError("select a CMP profile name or a file, not both")
    if profile_file is not None:
        return Path(profile_file).resolve()
    if name is None:
        return DEFAULT_PROFILE_FILE
    try:
        return PROFILES[name]
    except KeyError as exc:
        raise ValueError(f"Unknown CMP profile {name!r}; available: {', '.join(PROFILES)}") from exc


def _profile_from_settings(settings: Mapping) -> CMPProfile:
    if not isinstance(settings, Mapping):
        raise ValueError(f"{_PROFILE_KEY} must be a mapping")
    return CMPProfile(**settings)


def load_cmp_profile(profile_file: str | Path | None = None) -> CMPProfile:
    """Load the selected YAML file, or the shipped default independently of the cwd."""
    path = resolve_profile_file(profile_file=profile_file)
    try:
        with path.open(encoding="utf-8") as source:
            data = yaml.load(source, Loader=_ProfileLoader)  # noqa: S506 - uses SafeLoader subclass
        if not isinstance(data, dict) or set(data) != {_PROFILE_KEY}:
            raise ValueError(f"expected only a top-level {_PROFILE_KEY} mapping")
        return _profile_from_settings(data[_PROFILE_KEY])
    except (OSError, ValueError, TypeError, yaml.YAMLError) as exc:
        raise ValueError(f"Invalid CMP profile file {path}: {exc}") from exc


def _activate(profile: CMPProfile) -> CMPProfile:
    global _active_profile
    _active_profile = profile
    return profile


def configure_cmp_profile(profile_file: str | Path | None = None) -> CMPProfile:
    """Validate and activate an explicit file or the shipped default."""
    return _activate(load_cmp_profile(profile_file))


def set_cmp_profile(name: str) -> CMPProfile:
    """Activate a shipped CMP profile by name."""
    return configure_cmp_profile(resolve_profile_file(name))


def configure_robot_profile(profile_file: str, robot_settings: Mapping, legacy_name: str | None = None) -> CMPProfile:
    """Ensure Robot's native YAML variables match the file consumed by Python."""
    path = resolve_profile_file(profile_file=profile_file)
    selected = load_cmp_profile(path)
    if selected != _profile_from_settings(robot_settings):
        raise ValueError("Robot CMP_PROFILE_SETTINGS does not match the selected CMP profile file")
    if legacy_name not in (None, "cmp"):
        if path != DEFAULT_PROFILE_FILE:
            raise ValueError("Use CMP_PROFILE_FILE or the legacy CMP_PROFILE name, not both")
        return set_cmp_profile(legacy_name)
    return _activate(selected)


def get_active_profile() -> CMPProfile:
    """Read the selected profile, initializing the shipped default on first use."""
    return _active_profile if _active_profile is not None else configure_cmp_profile()


def get_profile_value(key: str):
    """Read a profile field by name."""
    profile = get_active_profile()
    if key not in {field.name for field in fields(profile)}:
        raise KeyError(f"Unknown CMP profile field {key!r}")
    return getattr(profile, key)
