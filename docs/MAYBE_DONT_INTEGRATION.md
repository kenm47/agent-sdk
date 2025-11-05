# Maybe Don't Security Gateway Integration

This integration adds support for the Maybe Don't security gateway to the All-Hands Agent SDK, enabling runtime security policy enforcement for tool executions.

## Overview

The Maybe Don't gateway provides an additional layer of security by intercepting tool executions and making real-time decisions to ALLOW, DENY, or FLAG actions based on configured security policies.

## Features

- **Optional Integration**: Seamlessly integrates without affecting existing functionality when disabled
- **Configurable Behavior**: Control proxy endpoint, authentication, timeout, and failure modes
- **Security Alignment**: Maps SDK SecurityRisk levels to Maybe Don't severity flags
- **Error Handling**: Robust handling of timeouts, unreachable proxies, and authentication failures
- **Multiple Response Types**:
  - **ALLOW**: Tool executes normally
  - **DENY**: Tool execution is blocked, error observation returned
  - **FLAG**: Tool executes but action is logged for review

## Configuration

Add Maybe Don't configuration to your Agent initialization:

```python
from openhands.sdk import Agent, LLM
from pydantic import SecretStr

maybe_dont_config = {
    "enabled": True,                          # Toggle proxy on/off
    "endpoint": "https://maybedon.t/api/check",  # Proxy URL
    "auth_token": "your_jwt_or_bearer_token",    # Authentication
    "fail_mode": "closed",                    # "open" or "closed"
    "log_level": "all",                       # "all" or "flagged"
    "timeout": 5.0,                          # Request timeout (seconds)
}

agent = Agent(
    llm=llm,
    tools=tools,
    maybe_dont_config=maybe_dont_config,
    security_analyzer=LLMSecurityAnalyzer(),  # Optional but recommended
)
```

## Configuration Options

### `enabled` (bool)
- **Default**: `false`
- **Description**: Toggle proxy integration on/off

### `endpoint` (str)
- **Required when enabled**: Yes
- **Description**: Maybe Don't proxy URL endpoint

### `auth_token` (str)
- **Required when enabled**: Recommended
- **Description**: JWT or Bearer token for authentication

### `fail_mode` (str)
- **Default**: `"closed"`
- **Options**: `"open"` or `"closed"`
- **Description**: 
  - `"closed"`: Conservative - blocks execution on proxy failures (recommended for production)
  - `"open"`: Permissive - allows execution on proxy failures (useful for testing)
- **Note**: Authentication failures always DENY regardless of fail_mode

### `log_level` (str)
- **Default**: `"all"`
- **Options**: `"all"` or `"flagged"`
- **Description**:
  - `"all"`: Logs every proxy decision (verbose, useful for debugging)
  - `"flagged"`: Only logs FLAG actions (recommended for production)

### `timeout` (float)
- **Default**: `5.0`
- **Description**: Request timeout in seconds (keep low to maintain agent responsiveness)

## How It Works

### 1. Agent Initialization
When an Agent is created with `maybe_dont_config`, a `MaybeDontClient` is initialized during the first conversation state initialization.

### 2. Tool Execution Interception
Before each tool execution in `_execute_action_event`:
1. Tool name, action parameters, and risk level are sent to the proxy
2. The proxy evaluates the request and returns ALLOW, DENY, or FLAG
3. The agent handles the response accordingly

### 3. Response Handling

#### ALLOW
- Tool executes normally
- No additional logging or intervention

#### DENY
- Tool execution is blocked
- Error observation is created and returned to the LLM
- Action is logged with reason for denial

#### FLAG
- Tool executes normally
- Action is logged with severity and reason
- Can be used for audit trails and policy tuning

### 4. Error Handling

| Error Type | fail_mode="closed" | fail_mode="open" |
|------------|-------------------|------------------|
| Timeout | DENY | ALLOW |
| Unreachable | DENY | ALLOW |
| HTTP Error | DENY | ALLOW |
| Auth Failure | DENY (always) | DENY (always) |

## Security Integration

### Risk Level Mapping

The SDK's `SecurityRisk` levels are mapped to Maybe Don't severity:

| SecurityRisk | Maybe Don't Severity |
|--------------|---------------------|
| LOW | low |
| MEDIUM | medium |
| HIGH | high |
| UNKNOWN | medium (conservative default) |

### With LLMSecurityAnalyzer

When combined with `LLMSecurityAnalyzer`, risk scores are automatically passed to the Maybe Don't proxy:

```python
agent = Agent(
    llm=llm,
    tools=tools,
    security_analyzer=LLMSecurityAnalyzer(),  # Provides risk scores
    maybe_dont_config=maybe_dont_config,       # Enforces policies
)
```

This provides defense in depth:
1. LLM predicts risk levels for actions
2. Maybe Don't proxy evaluates against security policies
3. Both layers must approve for execution

## Example

See `examples/01_standalone_sdk/26_maybe_dont_integration.py` for a complete working example.

## Best Practices

1. **Start Conservative**: Use `fail_mode="closed"` in production
2. **Use Environment Variables**: Store sensitive config (tokens, endpoints) in environment variables
3. **Monitor FLAGS**: Review flagged actions regularly to tune policies
4. **Keep Timeouts Low**: Set timeout to 3-5 seconds to maintain agent responsiveness
5. **Enable Logging Wisely**: Use `log_level="flagged"` in production to reduce noise
6. **Combine Security Layers**: Use with `LLMSecurityAnalyzer` for defense in depth

## Testing

Comprehensive tests are available in:
- `tests/sdk/security/test_maybe_dont.py` - Unit tests for MaybeDontClient
- `tests/sdk/tool/test_to_responses_tool_security.py` - Integration tests with security tools

Run tests with:
```bash
pytest tests/sdk/security/test_maybe_dont.py -v
pytest tests/sdk/tool/test_to_responses_tool_security.py -v
```

## Architecture

### Key Components

1. **`MaybeDontConfig`** (`openhands/sdk/security/maybe_dont.py`)
   - Pydantic model for configuration validation
   - Ensures required fields are set when proxy is enabled

2. **`MaybeDontClient`** (`openhands/sdk/security/maybe_dont.py`)
   - HTTP client for proxy communication
   - Handles request formatting and response parsing
   - Implements error handling and fail_mode logic

3. **Agent Integration** (`openhands/sdk/agent/agent.py`)
   - Initializes client in `init_state()`
   - Intercepts tool execution in `_execute_action_event()`
   - Processes proxy responses (ALLOW/DENY/FLAG)

4. **Base Configuration** (`openhands/sdk/agent/base.py`)
   - Adds `maybe_dont_config` field to `AgentBase`
   - Makes configuration available to all agents

### Data Flow

```
Agent.step()
  └─> _execute_action_event()
      ├─> MaybeDontClient.check_tool_execution()
      │   ├─> POST to proxy endpoint
      │   └─> Parse response (ALLOW/DENY/FLAG)
      └─> Handle response
          ├─> ALLOW: Execute tool normally
          ├─> DENY: Return error observation
          └─> FLAG: Log warning, execute tool
```

## Limitations

- Proxy adds latency to tool execution (mitigated by low timeout)
- Requires network connectivity to proxy endpoint
- Authentication tokens must be managed securely
- Proxy failures in "closed" mode block all tool execution

## Future Enhancements

Potential future improvements:
- Caching of frequently-used decisions
- Batch evaluation of multiple tools
- Streaming responses for long-running checks
- Integration with conversation context for LLM awareness of flags
- Support for custom severity mappings
- Metrics and observability integration
