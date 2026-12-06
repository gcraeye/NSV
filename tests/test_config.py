"""Tests for environment-driven configuration."""

from __future__ import annotations

import pytest

from nsv.errors import ConfigurationError
from nsv.vendors.checkpoint.config import ManagementApiConfig


def base_env() -> dict[str, str]:
    return {
        "NSV_CPMGMT_URL": "mgmt.example.invalid/",
        "NSV_CPMGMT_USERNAME": "readonly",
        "NSV_CPMGMT_PASSWORD": " secret with spaces ",
        "NSV_CPMGMT_LAYER": "Network",
    }


def test_config_defaults_and_url_normalization() -> None:
    config = ManagementApiConfig.from_env(base_env())

    assert config.base_url == "https://mgmt.example.invalid"
    assert config.password == " secret with spaces "
    assert config.layer == "Network"
    assert config.package is None
    assert config.gateway is None
    assert config.verify_tls is True
    assert config.timeout == 15.0
    assert config.page_size == 500
    assert config.cache_ttl == 60.0


def test_config_optional_overrides() -> None:
    env = base_env() | {
        "NSV_CPMGMT_URL": "http://mgmt.local:8080/",
        "NSV_CPMGMT_PACKAGE": "Standard",
        "NSV_CPMGMT_GATEWAY": "gw-1",
        "NSV_CPMGMT_VERIFY_TLS": "false",
        "NSV_CPMGMT_TIMEOUT": "2.5",
        "NSV_CPMGMT_PAGE_SIZE": "50",
        "NSV_CPMGMT_CACHE_TTL": "0",
    }

    config = ManagementApiConfig.from_env(env)

    assert config.base_url == "http://mgmt.local:8080"
    assert config.package == "Standard"
    assert config.gateway == "gw-1"
    assert config.verify_tls is False
    assert config.timeout == 2.5
    assert config.page_size == 50
    assert config.cache_ttl == 0.0


@pytest.mark.parametrize(
    "missing",
    [
        "NSV_CPMGMT_URL",
        "NSV_CPMGMT_USERNAME",
        "NSV_CPMGMT_PASSWORD",
        "NSV_CPMGMT_LAYER",
    ],
)
def test_missing_required_variable_is_configuration_error(missing: str) -> None:
    env = base_env()
    del env[missing]

    with pytest.raises(ConfigurationError, match=missing):
        ManagementApiConfig.from_env(env)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("NSV_CPMGMT_VERIFY_TLS", "maybe"),
        ("NSV_CPMGMT_TIMEOUT", "soon"),
        ("NSV_CPMGMT_TIMEOUT", "0"),
        ("NSV_CPMGMT_PAGE_SIZE", "1.5"),
        ("NSV_CPMGMT_PAGE_SIZE", "0"),
        ("NSV_CPMGMT_CACHE_TTL", "-1"),
        ("NSV_CPMGMT_CACHE_TTL", "soon"),
    ],
)
def test_invalid_optional_variable_is_configuration_error(name: str, value: str) -> None:
    env = base_env() | {name: value}

    with pytest.raises(ConfigurationError):
        ManagementApiConfig.from_env(env)
