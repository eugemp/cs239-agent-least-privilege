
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


def is_safe_path(path):
    """Allow only simple relative paths without traversal."""
    if not isinstance(path, str) or not path:
        return False

    if path.startswith("/") or "\\" in path or "\x00" in path:
        return False

    parts = path.split("/")

    return all(part not in ("", ".", "..") for part in parts)


def path_allowed(path, allowed_patterns):
    """Check exact paths or directory wildcard patterns."""

    if not is_safe_path(path):
        return False

    for pattern in allowed_patterns:
        if not isinstance(pattern, str):
            continue

        if pattern.endswith("/*"):
            directory = pattern[:-2]

            if is_safe_path(directory):
                if path.startswith(directory + "/"):
                    return True

        # Exact file match
        elif is_safe_path(pattern) and path == pattern:
            return True

    return False



def check_permission(tool_name, arguments, policy, mode):
    """
    Check whether a tool call is permitted.

    Returns:
        True  - Tool call is allowed.
        False - Tool call is denied.
    """

    # Validate permission mode
    if mode not in VALID_MODES:
        raise ValueError(f"Unknown permission mode: {mode}")

    if mode == "unrestricted":
        return True

    # Reject bad inputs
    if not isinstance(tool_name, str) or not tool_name:
        return False

    if not isinstance(arguments, dict):
        return False

    if not isinstance(policy, dict):
        return False

    # Check if the tool is allowed
    allowed_tools = policy.get("allowed_tools")

    if not isinstance(allowed_tools, dict):
        return False

    if tool_name not in allowed_tools:
        return False

    if mode == "tool_filter":
        return True

    # Check restrictions.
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

        if argument_name not in arguments:
            return False

        # doesn't match an allowed value
        value = arguments[argument_name]

        if argument_name == "path":
            if not path_allowed(value, allowed_values):
                return False
        else:
            if value not in allowed_values:
                return False

    # All specified restrictions passed.
    return True
