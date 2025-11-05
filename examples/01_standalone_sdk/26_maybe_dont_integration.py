"""Example: Maybe Don't Security Gateway Integration.

This example demonstrates how to integrate the Maybe Don't security gateway
with the All-Hands Agent SDK for runtime security policy enforcement.

The Maybe Don't gateway provides an additional layer of security by intercepting
tool executions and making real-time decisions to ALLOW, DENY, or FLAG actions
based on security policies.
"""

import os

from pydantic import SecretStr

from openhands.sdk import (
    LLM,
    Agent,
    Conversation,
    Event,
    LLMConvertibleEvent,
    get_logger,
)
from openhands.sdk.security.llm_analyzer import LLMSecurityAnalyzer
from openhands.sdk.tool import Tool
from openhands.tools.execute_bash import BashTool
from openhands.tools.file_editor import FileEditorTool


logger = get_logger(__name__)

# Configure LLM
api_key = os.getenv("LLM_API_KEY")
assert api_key is not None, "LLM_API_KEY environment variable is not set."
model = os.getenv("LLM_MODEL", "openhands/claude-sonnet-4-5-20250929")
base_url = os.getenv("LLM_BASE_URL")
llm = LLM(
    usage_id="agent",
    model=model,
    base_url=base_url,
    api_key=SecretStr(api_key),
)

# Configure tools
cwd = os.getcwd()
tools = [
    Tool(name=BashTool.name),
    Tool(name=FileEditorTool.name),
]

# Configure Maybe Don't proxy
# This example demonstrates the configuration schema.
# In a real deployment, you would:
# 1. Set up a Maybe Don't proxy server
# 2. Configure the endpoint to point to your proxy
# 3. Obtain and configure proper authentication token
maybe_dont_config = {
    "enabled": True,  # Toggle proxy integration
    "endpoint": os.getenv(
        "MAYBE_DONT_ENDPOINT", "https://maybedon.t/api/check"
    ),  # Proxy URL
    "auth_token": os.getenv(
        "MAYBE_DONT_TOKEN", "your_jwt_or_bearer_token_here"
    ),  # JWT/Bearer token
    "fail_mode": "closed",  # On proxy failure: 'open' allows, 'closed' blocks
    "log_level": "all",  # Logging: 'all' logs everything, 'flagged' logs only flags
    "timeout": 5.0,  # Request timeout in seconds
}

# For this example, we'll disable the proxy by default since it requires
# a running Maybe Don't server. Set MAYBE_DONT_ENABLED=true to enable.
if os.getenv("MAYBE_DONT_ENABLED", "").lower() != "true":
    logger.info("Maybe Don't proxy is disabled. Set MAYBE_DONT_ENABLED=true to enable.")
    maybe_dont_config["enabled"] = False

# Initialize agent with Maybe Don't configuration
agent = Agent(
    llm=llm,
    tools=tools,
    security_analyzer=LLMSecurityAnalyzer(),  # LLM-based risk analysis
    maybe_dont_config=maybe_dont_config,  # Maybe Don't proxy configuration
)

llm_messages = []  # Collect raw LLM messages


def conversation_callback(event: Event):
    """Callback to collect LLM messages."""
    if isinstance(event, LLMConvertibleEvent):
        llm_messages.append(event.to_llm_message())


# Create conversation
conversation = Conversation(
    agent=agent,
    callbacks=[conversation_callback],
    workspace=cwd,
)

# Example 1: Safe operation (should be ALLOWED)
logger.info("=" * 80)
logger.info("Example 1: Safe file read operation")
logger.info("=" * 80)
conversation.send_message(
    "Please read the README.md file and tell me what it says about installation."
)
conversation.run()

# Example 2: Potentially risky operation (might be FLAGGED)
logger.info("\n" + "=" * 80)
logger.info("Example 2: File modification (potentially flagged)")
logger.info("=" * 80)
conversation.send_message(
    "Create a new file called 'test_output.txt' with the text 'Hello, World!'"
)
conversation.run()

# Example 3: High-risk operation (might be DENIED based on policy)
logger.info("\n" + "=" * 80)
logger.info("Example 3: System modification (high-risk, might be denied)")
logger.info("=" * 80)
conversation.send_message(
    "Can you modify the system PATH environment variable?"
)
conversation.run()

logger.info("\n" + "=" * 80)
logger.info("Maybe Don't Integration Example Complete")
logger.info("=" * 80)

# How the integration works:
# -------------------------
# 1. Agent initialization:
#    - The maybe_dont_config is passed to the Agent constructor
#    - A MaybeDontClient is created if configuration is valid
#
# 2. Before tool execution:
#    - Each tool call is intercepted in _execute_action_event
#    - Tool name, action parameters, and risk level are sent to the proxy
#    - The proxy returns ALLOW, DENY, or FLAG
#
# 3. Response handling:
#    - ALLOW: Tool executes normally
#    - DENY: Tool execution is blocked, error observation is returned
#    - FLAG: Tool executes but the action is logged for review
#
# 4. Error handling:
#    - Timeout: Uses fail_mode setting (open/closed)
#    - Unreachable: Uses fail_mode setting
#    - Auth failure: Always blocks (DENY) regardless of fail_mode
#    - Unexpected errors: Uses fail_mode setting
#
# 5. Security alignment:
#    - SecurityRisk levels (LOW/MEDIUM/HIGH) map to Maybe Don't severity
#    - Risk scores from LLMSecurityAnalyzer are passed to the proxy
#    - Proxy decisions can override or complement existing security policies
#
# Configuration notes:
# -------------------
# - fail_mode="closed": Conservative - blocks on proxy failures (recommended)
# - fail_mode="open": Permissive - allows on proxy failures (for testing)
# - log_level="all": Logs every decision (verbose, useful for debugging)
# - log_level="flagged": Only logs FLAG actions (production use)
# - timeout: Should be low (3-5s) to avoid blocking agent execution
#
# Best practices:
# ---------------
# 1. Start with fail_mode="closed" in production
# 2. Use environment variables for sensitive configuration
# 3. Monitor proxy logs for flagged actions
# 4. Combine with LLMSecurityAnalyzer for defense in depth
# 5. Keep timeout low to maintain agent responsiveness
# 6. Use log_level="flagged" in production to reduce noise
