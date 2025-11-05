"""Maybe Don't proxy adapter for All-Hands Agent SDK.

This module provides integration with the Maybe Don't security gateway,
enabling runtime security policy enforcement for tool executions.
"""

from __future__ import annotations

import enum
from typing import Any

import httpx
from pydantic import BaseModel, Field

from openhands.sdk.logger import get_logger
from openhands.sdk.security.risk import SecurityRisk


logger = get_logger(__name__)


class MaybeDontAction(str, enum.Enum):
    """Actions returned by Maybe Don't proxy."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    FLAG = "FLAG"


class MaybeDontSeverity(str, enum.Enum):
    """Severity levels used by Maybe Don't.

    Maps to SecurityRisk levels for compatibility.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class MaybeDontConfig(BaseModel):
    """Configuration for Maybe Don't proxy integration."""

    enabled: bool = Field(
        default=False, description="Toggle proxy integration on/off"
    )
    endpoint: str = Field(
        default="", description="Maybe Don't proxy URL endpoint"
    )
    auth_token: str = Field(default="", description="JWT/Bearer authentication token")
    fail_mode: str = Field(
        default="closed",
        description=(
            "Behavior on proxy failure: 'open' allows execution, "
            "'closed' blocks it"
        ),
    )
    log_level: str = Field(
        default="all",
        description=(
            "Logging level: 'all' logs all decisions, "
            "'flagged' logs only flags"
        ),
    )
    timeout: float = Field(
        default=5.0, description="Request timeout in seconds (default: 5s)"
    )

    def validate_config(self) -> bool:
        """Validate that required fields are set when enabled."""
        if not self.enabled:
            return True

        if not self.endpoint:
            logger.error("Maybe Don't enabled but endpoint not configured")
            return False

        if not self.auth_token:
            logger.warning(
                "Maybe Don't enabled but auth_token not configured - "
                "this may cause authentication failures"
            )

        if self.fail_mode not in ["open", "closed"]:
            logger.error(f"Invalid fail_mode: {self.fail_mode}")
            return False

        return True


class MaybeDontRequest(BaseModel):
    """Request payload for Maybe Don't proxy."""

    tool_name: str
    action: dict[str, Any]
    risk_level: str | None = None
    context: dict[str, Any] | None = None


class MaybeDontResponse(BaseModel):
    """Response from Maybe Don't proxy."""

    action: MaybeDontAction
    severity: MaybeDontSeverity | None = None
    reason: str | None = None
    metadata: dict[str, Any] | None = None


class MaybeDontClient:
    """Client for communicating with Maybe Don't security proxy.

    This client handles all communication with the Maybe Don't gateway,
    including request formatting, response parsing, and error handling.
    """

    def __init__(self, config: MaybeDontConfig):
        """Initialize Maybe Don't client.

        Args:
            config: Configuration for the proxy connection.
        """
        self.config = config
        self._client: httpx.Client | None = None

        if config.enabled and not config.validate_config():
            logger.error("Invalid Maybe Don't configuration - disabling proxy")
            self.config.enabled = False

    @property
    def client(self) -> httpx.Client:
        """Get or create HTTP client."""
        if self._client is None:
            headers = {}
            if self.config.auth_token:
                headers["Authorization"] = f"Bearer {self.config.auth_token}"

            self._client = httpx.Client(
                headers=headers,
                timeout=httpx.Timeout(self.config.timeout),
            )
        return self._client

    def check_tool_execution(
        self,
        tool_name: str,
        action: dict[str, Any],
        risk_level: SecurityRisk | None = None,
        context: dict[str, Any] | None = None,
    ) -> MaybeDontResponse:
        """Check if tool execution should be allowed via Maybe Don't proxy.

        Args:
            tool_name: Name of the tool to execute.
            action: Action parameters as a dictionary.
            risk_level: Optional security risk level from analyzer.
            context: Optional additional context for the decision.

        Returns:
            MaybeDontResponse with the proxy decision.

        Raises:
            httpx.HTTPError: On network or HTTP errors.
        """
        if not self.config.enabled:
            # Proxy disabled, allow all executions
            return MaybeDontResponse(action=MaybeDontAction.ALLOW)

        # Map SecurityRisk to Maybe Don't severity
        severity_str = None
        if risk_level is not None:
            severity_str = self._map_risk_to_severity(risk_level)

        request = MaybeDontRequest(
            tool_name=tool_name,
            action=action,
            risk_level=severity_str,
            context=context,
        )

        try:
            logger.debug(
                f"Checking tool execution with Maybe Don't: {tool_name} "
                f"(risk: {severity_str})"
            )

            response = self.client.post(
                self.config.endpoint, json=request.model_dump(exclude_none=True)
            )
            response.raise_for_status()

            result = MaybeDontResponse.model_validate(response.json())

            if self.config.log_level == "all" or (
                self.config.log_level == "flagged"
                and result.action == MaybeDontAction.FLAG
            ):
                logger.info(
                    f"Maybe Don't decision for {tool_name}: {result.action} "
                    f"(severity: {result.severity}, reason: {result.reason})"
                )

            return result

        except httpx.TimeoutException as e:
            logger.error(f"Maybe Don't proxy timeout after {self.config.timeout}s: {e}")
            return self._handle_proxy_failure("timeout")

        except httpx.HTTPStatusError as e:
            if e.response.status_code == 401 or e.response.status_code == 403:
                logger.error(
                    f"Maybe Don't authentication failed (HTTP {e.response.status_code})"
                )
                # Always block on auth failures
                return MaybeDontResponse(
                    action=MaybeDontAction.DENY,
                    reason="Authentication failed with Maybe Don't proxy",
                )
            logger.error(f"Maybe Don't proxy HTTP error: {e}")
            return self._handle_proxy_failure(f"HTTP {e.response.status_code}")

        except httpx.RequestError as e:
            logger.error(f"Maybe Don't proxy unreachable: {e}")
            return self._handle_proxy_failure("unreachable")

        except Exception as e:
            logger.error(f"Unexpected error communicating with Maybe Don't: {e}")
            return self._handle_proxy_failure("unexpected error")

    def _handle_proxy_failure(self, reason: str) -> MaybeDontResponse:
        """Handle proxy communication failures based on fail_mode.

        Args:
            reason: Description of the failure.

        Returns:
            MaybeDontResponse based on configured fail_mode.
        """
        if self.config.fail_mode == "open":
            logger.warning(
                f"Maybe Don't proxy failure ({reason}), but fail_mode=open - "
                "allowing execution"
            )
            return MaybeDontResponse(
                action=MaybeDontAction.ALLOW,
                reason=f"Proxy failure ({reason}) with fail_mode=open",
            )
        else:
            logger.warning(
                f"Maybe Don't proxy failure ({reason}), fail_mode=closed - "
                "blocking execution"
            )
            return MaybeDontResponse(
                action=MaybeDontAction.DENY,
                reason=f"Proxy failure ({reason}) with fail_mode=closed",
            )

    def _map_risk_to_severity(self, risk: SecurityRisk) -> str:
        """Map SecurityRisk enum to Maybe Don't severity string.

        Args:
            risk: SecurityRisk level.

        Returns:
            Maybe Don't severity string.
        """
        mapping = {
            SecurityRisk.LOW: MaybeDontSeverity.LOW.value,
            SecurityRisk.MEDIUM: MaybeDontSeverity.MEDIUM.value,
            SecurityRisk.HIGH: MaybeDontSeverity.HIGH.value,
            # Conservative default
            SecurityRisk.UNKNOWN: MaybeDontSeverity.MEDIUM.value,
        }
        return mapping.get(risk, MaybeDontSeverity.MEDIUM.value)

    def close(self) -> None:
        """Close the HTTP client and clean up resources."""
        if self._client is not None:
            self._client.close()
            self._client = None
