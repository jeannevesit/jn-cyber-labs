"""Tests for jn_core Scope & Approval Engine."""

import pytest

from jn_core.models import TargetScope
from jn_core.scope import ScopeGuard, ScopeViolationError


def test_default_scope_allows_private_lab_networks() -> None:
    guard = ScopeGuard()
    assert guard.is_allowed("127.0.0.1") is True
    assert guard.is_allowed("10.0.0.5") is True
    assert guard.is_allowed("192.168.1.42") is True
    assert guard.is_allowed("localhost") is True


def test_default_scope_blocks_public_internet_targets() -> None:
    guard = ScopeGuard()
    assert guard.is_allowed("8.8.8.8") is False
    assert guard.is_allowed("example.com") is False

    with pytest.raises(ScopeViolationError):
        guard.assert_allowed("1.1.1.1")


def test_custom_scope_allows_explicit_host() -> None:
    scope = TargetScope(
        name="docker-lab",
        allowed_cidrs=["172.20.0.0/16"],
        allowed_hosts=["web-target"],
    )
    guard = ScopeGuard(scope)
    assert guard.is_allowed("web-target") is True
    assert guard.is_allowed("172.20.0.10") is True
    assert guard.is_allowed("10.0.0.1") is False
