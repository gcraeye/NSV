"""Check Point Management API configuration."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field

from nsv.errors import ConfigurationError


def _required(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "").strip()
    if not value:
        raise ConfigurationError(f"Missing required environment variable: {name}")
    return value


def _required_secret(env: Mapping[str, str], name: str) -> str:
    value = env.get(name, "")
    if not value.strip():
        raise ConfigurationError(f"Missing required environment variable: {name}")
    return value


def _optional(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name, "").strip()
    return value or None


def _parse_bool(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    value = raw.casefold()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"{name} must be a boolean value (true/false)")


def _parse_positive_int(env: Mapping[str, str], name: str, default: int) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be an integer") from exc
    if value <= 0:
        raise ConfigurationError(f"{name} must be greater than zero")
    return value


def _parse_positive_float(env: Mapping[str, str], name: str, default: float) -> float:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be a number") from exc
    if value <= 0:
        raise ConfigurationError(f"{name} must be greater than zero")
    return value


def _parse_non_negative_float(
    env: Mapping[str, str],
    name: str,
    default: float,
) -> float:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ConfigurationError(f"{name} must be a number") from exc
    if value < 0:
        raise ConfigurationError(f"{name} must be greater than or equal to zero")
    return value


@dataclass(frozen=True, slots=True)
class ManagementApiConfig:
    """Connection settings for the Check Point Management API."""

    base_url: str
    username: str
    password: str = field(repr=False)
    layer: str
    package: str | None = None
    gateway: str | None = None
    verify_tls: bool = True
    timeout: float = 15.0
    page_size: int = 500
    cache_ttl: float = 60.0

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> ManagementApiConfig:
        env = os.environ if environ is None else environ
        base_url = _required(env, "NSV_CPMGMT_URL").rstrip("/")
        if "://" not in base_url:
            base_url = f"https://{base_url}"
        return cls(
            base_url=base_url,
            username=_required(env, "NSV_CPMGMT_USERNAME"),
            password=_required_secret(env, "NSV_CPMGMT_PASSWORD"),
            layer=_required(env, "NSV_CPMGMT_LAYER"),
            package=_optional(env, "NSV_CPMGMT_PACKAGE"),
            gateway=_optional(env, "NSV_CPMGMT_GATEWAY"),
            verify_tls=_parse_bool(env, "NSV_CPMGMT_VERIFY_TLS", True),
            timeout=_parse_positive_float(env, "NSV_CPMGMT_TIMEOUT", 15.0),
            page_size=_parse_positive_int(env, "NSV_CPMGMT_PAGE_SIZE", 500),
            cache_ttl=_parse_non_negative_float(env, "NSV_CPMGMT_CACHE_TTL", 60.0),
        )
