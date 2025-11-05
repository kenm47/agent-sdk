"""Tests for Maybe Don't proxy integration."""

import pytest
from unittest.mock import Mock, patch
import httpx

from openhands.sdk.security.maybe_dont import (
    MaybeDontAction,
    MaybeDontClient,
    MaybeDontConfig,
    MaybeDontResponse,
    MaybeDontSeverity,
)
from openhands.sdk.security.risk import SecurityRisk


class TestMaybeDontConfig:
    """Test MaybeDontConfig validation and initialization."""

    def test_default_config(self):
        """Test default configuration values."""
        config = MaybeDontConfig()
        assert config.enabled is False
        assert config.endpoint == ""
        assert config.auth_token == ""
        assert config.fail_mode == "closed"
        assert config.log_level == "all"
        assert config.timeout == 5.0

    def test_valid_config(self):
        """Test valid configuration."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://test.example.com/api",
            auth_token="test-token",
            fail_mode="open",
            log_level="flagged",
        )
        assert config.validate_config() is True

    def test_config_validation_disabled(self):
        """Test that validation passes when disabled."""
        config = MaybeDontConfig(enabled=False)
        assert config.validate_config() is True

    def test_config_validation_missing_endpoint(self):
        """Test that validation fails when enabled but endpoint missing."""
        config = MaybeDontConfig(enabled=True, auth_token="test")
        assert config.validate_config() is False

    def test_config_validation_invalid_fail_mode(self):
        """Test that validation fails with invalid fail_mode."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://test.example.com",
            auth_token="test",
            fail_mode="invalid",
        )
        assert config.validate_config() is False


class TestMaybeDontClient:
    """Test MaybeDontClient functionality."""

    def test_client_disabled(self):
        """Test that disabled client allows all executions."""
        config = MaybeDontConfig(enabled=False)
        client = MaybeDontClient(config)

        response = client.check_tool_execution(
            tool_name="test_tool", action={"param": "value"}
        )

        assert response.action == MaybeDontAction.ALLOW

    def test_client_allow_response(self):
        """Test successful ALLOW response from proxy."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://test.example.com/api",
            auth_token="test-token",
        )
        client = MaybeDontClient(config)

        mock_response = Mock()
        mock_response.json.return_value = {
            "action": "ALLOW",
            "severity": "low",
            "reason": "Safe operation",
        }
        mock_response.raise_for_status = Mock()

        with patch.object(client.client, "post", return_value=mock_response):
            response = client.check_tool_execution(
                tool_name="test_tool",
                action={"param": "value"},
                risk_level=SecurityRisk.LOW,
            )

        assert response.action == MaybeDontAction.ALLOW
        assert response.severity == MaybeDontSeverity.LOW

    def test_client_deny_response(self):
        """Test DENY response from proxy."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://test.example.com/api",
            auth_token="test-token",
        )
        client = MaybeDontClient(config)

        mock_response = Mock()
        mock_response.json.return_value = {
            "action": "DENY",
            "severity": "high",
            "reason": "Dangerous operation detected",
        }
        mock_response.raise_for_status = Mock()

        with patch.object(client.client, "post", return_value=mock_response):
            response = client.check_tool_execution(
                tool_name="test_tool",
                action={"param": "value"},
                risk_level=SecurityRisk.HIGH,
            )

        assert response.action == MaybeDontAction.DENY
        assert response.severity == MaybeDontSeverity.HIGH
        assert "Dangerous operation" in response.reason

    def test_client_flag_response(self):
        """Test FLAG response from proxy."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://test.example.com/api",
            auth_token="test-token",
        )
        client = MaybeDontClient(config)

        mock_response = Mock()
        mock_response.json.return_value = {
            "action": "FLAG",
            "severity": "medium",
            "reason": "Potentially risky operation",
        }
        mock_response.raise_for_status = Mock()

        with patch.object(client.client, "post", return_value=mock_response):
            response = client.check_tool_execution(
                tool_name="test_tool",
                action={"param": "value"},
                risk_level=SecurityRisk.MEDIUM,
            )

        assert response.action == MaybeDontAction.FLAG
        assert response.severity == MaybeDontSeverity.MEDIUM

    def test_client_timeout_fail_closed(self):
        """Test timeout handling with fail_mode=closed."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://test.example.com/api",
            auth_token="test-token",
            fail_mode="closed",
            timeout=1.0,
        )
        client = MaybeDontClient(config)

        with patch.object(
            client.client, "post", side_effect=httpx.TimeoutException("Timeout")
        ):
            response = client.check_tool_execution(
                tool_name="test_tool", action={"param": "value"}
            )

        assert response.action == MaybeDontAction.DENY
        assert "timeout" in response.reason.lower()

    def test_client_timeout_fail_open(self):
        """Test timeout handling with fail_mode=open."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://test.example.com/api",
            auth_token="test-token",
            fail_mode="open",
            timeout=1.0,
        )
        client = MaybeDontClient(config)

        with patch.object(
            client.client, "post", side_effect=httpx.TimeoutException("Timeout")
        ):
            response = client.check_tool_execution(
                tool_name="test_tool", action={"param": "value"}
            )

        assert response.action == MaybeDontAction.ALLOW
        assert "timeout" in response.reason.lower()

    def test_client_auth_failure(self):
        """Test authentication failure always blocks execution."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://test.example.com/api",
            auth_token="invalid-token",
            fail_mode="open",  # Even with fail_mode=open
        )
        client = MaybeDontClient(config)

        mock_response = Mock()
        mock_response.status_code = 401
        error = httpx.HTTPStatusError("Auth failed", request=Mock(), response=mock_response)

        with patch.object(client.client, "post", side_effect=error):
            response = client.check_tool_execution(
                tool_name="test_tool", action={"param": "value"}
            )

        # Auth failures should always DENY, even with fail_mode=open
        assert response.action == MaybeDontAction.DENY
        assert "Authentication failed" in response.reason

    def test_client_unreachable_fail_closed(self):
        """Test unreachable proxy with fail_mode=closed."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://unreachable.example.com/api",
            auth_token="test-token",
            fail_mode="closed",
        )
        client = MaybeDontClient(config)

        with patch.object(
            client.client,
            "post",
            side_effect=httpx.RequestError("Connection refused"),
        ):
            response = client.check_tool_execution(
                tool_name="test_tool", action={"param": "value"}
            )

        assert response.action == MaybeDontAction.DENY
        assert "unreachable" in response.reason.lower()

    def test_client_unreachable_fail_open(self):
        """Test unreachable proxy with fail_mode=open."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://unreachable.example.com/api",
            auth_token="test-token",
            fail_mode="open",
        )
        client = MaybeDontClient(config)

        with patch.object(
            client.client,
            "post",
            side_effect=httpx.RequestError("Connection refused"),
        ):
            response = client.check_tool_execution(
                tool_name="test_tool", action={"param": "value"}
            )

        assert response.action == MaybeDontAction.ALLOW
        assert "unreachable" in response.reason.lower()

    def test_risk_to_severity_mapping(self):
        """Test mapping of SecurityRisk to Maybe Don't severity."""
        config = MaybeDontConfig(enabled=True, endpoint="http://test", auth_token="test")
        client = MaybeDontClient(config)

        assert client._map_risk_to_severity(SecurityRisk.LOW) == "low"
        assert client._map_risk_to_severity(SecurityRisk.MEDIUM) == "medium"
        assert client._map_risk_to_severity(SecurityRisk.HIGH) == "high"
        # UNKNOWN maps to MEDIUM as conservative default
        assert client._map_risk_to_severity(SecurityRisk.UNKNOWN) == "medium"

    def test_client_close(self):
        """Test client cleanup."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="https://test.example.com/api",
            auth_token="test-token",
        )
        client = MaybeDontClient(config)

        # Access client to initialize it
        _ = client.client

        assert client._client is not None
        client.close()
        assert client._client is None


class TestMaybeDontIntegration:
    """Integration tests for Maybe Don't with agent."""

    def test_invalid_config_disables_proxy(self):
        """Test that invalid config automatically disables the proxy."""
        config = MaybeDontConfig(
            enabled=True,
            endpoint="",  # Invalid: missing endpoint
            auth_token="test",
        )
        client = MaybeDontClient(config)

        # Should be automatically disabled due to invalid config
        assert client.config.enabled is False

        # Should allow all executions
        response = client.check_tool_execution(
            tool_name="test_tool", action={"param": "value"}
        )
        assert response.action == MaybeDontAction.ALLOW
