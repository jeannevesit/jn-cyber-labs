"""Scope & Approval Engine — enforces authorized target boundaries."""

from __future__ import annotations

import ipaddress

from jn_core.models import TargetScope


class ScopeViolationError(PermissionError):
    """Raised when an operation targets a host or IP outside the authorized scope."""


class ScopeGuard:
    """Validates IPs and hostnames against an explicit TargetScope."""

    def __init__(self, scope: TargetScope | None = None) -> None:
        self.scope = scope or TargetScope()
        self._networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in self.scope.allowed_cidrs
        ]
        self._hosts = {host.lower().strip() for host in self.scope.allowed_hosts}

    def is_allowed(self, target: str) -> bool:
        """Return True if an IP address or hostname is explicitly within scope."""
        normalized = target.strip().lower()
        if not normalized:
            return False

        if normalized in self._hosts:
            return True

        try:
            ip = ipaddress.ip_address(normalized)
        except ValueError:
            return False

        return any(ip in network for network in self._networks)

    def assert_allowed(self, target: str) -> None:
        """Raise ScopeViolationError if target is outside the authorized scope."""
        if not self.is_allowed(target):
            raise ScopeViolationError(
                f"Target '{target}' is outside authorized scope '{self.scope.name}'."
            )
