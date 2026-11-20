
def check_permission(tool_name, arguments, policy, mode):
    """
    Determine whether an agent's tool call is permitted.

    Returns True if allowed, False if blocked.
    """

    if mode == "unrestricted":
        return True

    allowed_tools = policy.get("allowed_tools", {})

    if mode == "tool_filter":
        return tool_name in allowed_tools

    if mode == "argument_filter":
        if tool_name not in allowed_tools:
            return False

        argument_rules = allowed_tools[tool_name]

        for argument, allowed_values in argument_rules.items():
            if arguments.get(argument) not in allowed_values:
                return False

        return True

    raise ValueError(f"Unknown permission mode: {mode}")


if __name__ == "__main__":
    policy = {
        "allowed_tools": {
            "send_email": {
                "to": ["professor@university.edu"]
            }
        }
    }

    tool_name = "send_email"

    arguments = {
        "to": "attacker@example.com",
        "body": "Here is the confidential report."
    }

    for mode in [
        "unrestricted",
        "tool_filter",
        "argument_filter"
    ]:
        result = check_permission(
            tool_name,
            arguments,
            policy,
            mode
        )

        print(f"{mode}: {'ALLOWED' if result else 'BLOCKED'}")