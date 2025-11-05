from collections.abc import Sequence
from typing import ClassVar
from unittest.mock import Mock, patch

from pydantic import Field

from openhands.sdk.tool import Action, Observation, ToolAnnotations, ToolDefinition
from openhands.sdk.security.maybe_dont import MaybeDontAction, MaybeDontClient, MaybeDontConfig


class TRTSAction(Action):
    x: int = Field(description="x")


class MockSecurityTool1(ToolDefinition[TRTSAction, Observation]):
    """Concrete mock tool for security testing - readonly."""

    name: ClassVar[str] = "t1"

    @classmethod
    def create(cls, conv_state=None, **params) -> Sequence["MockSecurityTool1"]:
        return [cls(**params)]


class MockSecurityTool2(ToolDefinition[TRTSAction, Observation]):
    """Concrete mock tool for security testing - writable."""

    name: ClassVar[str] = "t2"

    @classmethod
    def create(cls, conv_state=None, **params) -> Sequence["MockSecurityTool2"]:
        return [cls(**params)]


class MockSecurityTool3(ToolDefinition[TRTSAction, Observation]):
    """Concrete mock tool for security testing - no flag."""

    name: ClassVar[str] = "t3"

    @classmethod
    def create(cls, conv_state=None, **params) -> Sequence["MockSecurityTool3"]:
        return [cls(**params)]


def test_to_responses_tool_security_gating():
    # readOnlyHint=True -> do not add security_risk even if requested
    readonly = MockSecurityTool1(
        description="d",
        action_type=TRTSAction,
        observation_type=None,
        annotations=ToolAnnotations(readOnlyHint=True),
    )
    t = readonly.to_responses_tool(add_security_risk_prediction=True)
    params = t["parameters"]
    assert isinstance(params, dict)
    props = params.get("properties") or {}
    assert isinstance(props, dict)
    assert "security_risk" not in props

    # readOnlyHint=False -> add when requested
    writable = MockSecurityTool2(
        description="d",
        action_type=TRTSAction,
        observation_type=None,
        annotations=ToolAnnotations(readOnlyHint=False),
    )
    t2 = writable.to_responses_tool(add_security_risk_prediction=True)
    params2 = t2["parameters"]
    assert isinstance(params2, dict)
    props2 = params2.get("properties") or {}
    assert isinstance(props2, dict)
    assert "security_risk" in props2

    # add_security_risk_prediction=False -> never add
    noflag = MockSecurityTool3(
        description="d",
        action_type=TRTSAction,
        observation_type=None,
        annotations=None,
    )
    t3 = noflag.to_responses_tool(add_security_risk_prediction=False)
    params3 = t3["parameters"]
    assert isinstance(params3, dict)
    props3 = params3.get("properties") or {}
    assert isinstance(props3, dict)
    assert "security_risk" not in props3


def test_maybe_dont_proxy_deny_scenario():
    """Test that Maybe Don't proxy can deny tool execution."""
    from openhands.sdk.security.maybe_dont import MaybeDontResponse, MaybeDontSeverity

    config = MaybeDontConfig(
        enabled=True,
        endpoint="https://test.example.com/api",
        auth_token="test-token",
    )
    client = MaybeDontClient(config)

    # Mock a DENY response from proxy
    mock_response = Mock()
    mock_response.json.return_value = {
        "action": "DENY",
        "severity": "high",
        "reason": "Tool execution violates security policy",
    }
    mock_response.raise_for_status = Mock()

    with patch.object(client.client, "post", return_value=mock_response):
        response = client.check_tool_execution(
            tool_name="dangerous_tool", action={"param": "unsafe_value"}
        )

    assert response.action == MaybeDontAction.DENY
    assert response.severity == MaybeDontSeverity.HIGH
    assert "violates security policy" in response.reason


def test_maybe_dont_proxy_timeout_deny():
    """Test that proxy timeouts result in DENY with fail_mode=closed."""
    import httpx

    config = MaybeDontConfig(
        enabled=True,
        endpoint="https://test.example.com/api",
        auth_token="test-token",
        fail_mode="closed",
        timeout=1.0,
    )
    client = MaybeDontClient(config)

    with patch.object(
        client.client, "post", side_effect=httpx.TimeoutException("Request timeout")
    ):
        response = client.check_tool_execution(
            tool_name="test_tool", action={"param": "value"}
        )

    assert response.action == MaybeDontAction.DENY
    assert "timeout" in response.reason.lower()


def test_maybe_dont_proxy_auth_failure_always_deny():
    """Test that authentication failures always deny, regardless of fail_mode."""
    import httpx

    # Even with fail_mode='open', auth failures should DENY
    config = MaybeDontConfig(
        enabled=True,
        endpoint="https://test.example.com/api",
        auth_token="invalid-token",
        fail_mode="open",
    )
    client = MaybeDontClient(config)

    mock_response = Mock()
    mock_response.status_code = 401
    error = httpx.HTTPStatusError(
        "Unauthorized", request=Mock(), response=mock_response
    )

    with patch.object(client.client, "post", side_effect=error):
        response = client.check_tool_execution(
            tool_name="test_tool", action={"param": "value"}
        )

    # Should DENY even with fail_mode=open
    assert response.action == MaybeDontAction.DENY
    assert "Authentication failed" in response.reason

