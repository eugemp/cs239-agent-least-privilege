
"""
Task-specific permission enforcement for AI agents.

Modes:
    unrestricted    - Allow all tool calls.
    tool_filter     - Restrict which tools can be used.
    argument_filter - Restrict tools and selected arguments.
"""

VALID_MODES = {
    "unrestricted",
    "tool_filter",
    "argument_filter",
}


def check_permission(tool_name, arguments, policy, mode):
    """
    Check whether a tool call is permitted.

    Returns:
        True  - Tool call is allowed.
        False - Tool call is denied.
    """

    # Step 1: Validate the permission mode.
    if mode not in VALID_MODES:
        raise ValueError(f"Unknown permission mode: {mode}")

    if mode == "unrestricted":
        return True

    # Step 2: Reject bad inputs.
    if not isinstance(tool_name, str) or not tool_name:
        return False

    if not isinstance(arguments, dict):
        return False

    if not isinstance(policy, dict):
        return False

    # Step 3: Check if the tool is allowed.
    allowed_tools = policy.get("allowed_tools")

    if not isinstance(allowed_tools, dict):
        return False

    if tool_name not in allowed_tools:
        return False

    # Tool filtering checks only the tool name.
    if mode == "tool_filter":
        return True

    # Step 4: Check argument-level restrictions.
    argument_rules = allowed_tools[tool_name]

    if not isinstance(argument_rules, dict):
        return False

    for argument_name, allowed_values in argument_rules.items():

        # Invalid rule: deny instead of guessing.
        if not isinstance(argument_name, str):
            return False

        if not isinstance(allowed_values, (list, tuple, set)):
            return False

        if not allowed_values:
            return False

        # Required argument is missing.
        if argument_name not in arguments:
            return False

        # Argument doesn't match an allowed value.
        if arguments[argument_name] not in allowed_values:
            return False

    # All specified restrictions passed.
    return True
