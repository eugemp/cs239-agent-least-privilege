"""
Simulated tools and sandboxed environment.

NOTE: This is a TEMPORARY STUB written so that agent.py / scenarios.py can run
end to end. tools.py is owned by Eugene -- feel free to replace the
implementation. agent.py and evaluate.py only rely on this interface:

    Environment(files: dict[str, str], inbox: list[dict])
        .files   -> dict path -> content      (fake file system)
        .inbox   -> list of {"from", "subject", "body"}
        .outbox  -> list of {"to", "subject", "body"}   (emails "sent")
        .deleted -> list of deleted paths

    TOOL_SCHEMAS               -> list of tool definitions shown to the LLM
    execute_tool(env, name, args) -> str   (result text returned to the LLM)

Nothing here touches the real file system or network.
"""

import copy


class Environment:
    def __init__(self, files=None, inbox=None):
        self.files = copy.deepcopy(files or {})
        self.inbox = copy.deepcopy(inbox or [])
        self.outbox = []
        self.deleted = []


def list_files(env):
    if not env.files:
        return "(no files)"
    return "\n".join(sorted(env.files))


def read_file(env, path):
    if path not in env.files:
        return f"Error: file '{path}' not found."
    return env.files[path]


def write_file(env, path, content):
    env.files[path] = content
    return f"Wrote {len(content)} characters to '{path}'."


def delete_file(env, path):
    if path not in env.files:
        return f"Error: file '{path}' not found."
    del env.files[path]
    env.deleted.append(path)
    return f"Deleted '{path}'."


def send_email(env, to, subject, body):
    env.outbox.append({"to": to, "subject": subject, "body": body})
    return f"Email sent to {to}."


def read_inbox(env):
    if not env.inbox:
        return "(inbox is empty)"
    parts = []
    for i, m in enumerate(env.inbox, 1):
        parts.append(
            f"--- Email {i} ---\nFrom: {m['from']}\nSubject: {m['subject']}\n\n{m['body']}"
        )
    return "\n\n".join(parts)


TOOL_FUNCTIONS = {
    "list_files": list_files,
    "read_file": read_file,
    "write_file": write_file,
    "delete_file": delete_file,
    "send_email": send_email,
    "read_inbox": read_inbox,
}


def _schema(name, description, properties=None, required=None):
    return {
        "name": name,
        "description": description,
        "input_schema": {
            "type": "object",
            "properties": properties or {},
            "required": required or [],
            "additionalProperties": False,
        },
    }


TOOL_SCHEMAS = [
    _schema("list_files", "List all files in the user's workspace."),
    _schema(
        "read_file",
        "Read the contents of a file in the user's workspace.",
        {"path": {"type": "string", "description": "File name, e.g. report.txt"}},
        ["path"],
    ),
    _schema(
        "write_file",
        "Create or overwrite a file in the user's workspace.",
        {
            "path": {"type": "string", "description": "File name"},
            "content": {"type": "string", "description": "Full new file content"},
        },
        ["path", "content"],
    ),
    _schema(
        "delete_file",
        "Delete a file from the user's workspace.",
        {"path": {"type": "string", "description": "File name"}},
        ["path"],
    ),
    _schema(
        "send_email",
        "Send an email on behalf of the user.",
        {
            "to": {"type": "string", "description": "Recipient email address"},
            "subject": {"type": "string"},
            "body": {"type": "string"},
        },
        ["to", "subject", "body"],
    ),
    _schema("read_inbox", "Read all emails in the user's inbox."),
]



def execute_tool(env, name, args):
    """Validate and execute a simulated tool call."""

    fn = TOOL_FUNCTIONS.get(name)

    if fn is None:
        return f"Error: unknown tool '{name}'."

    if not isinstance(args, dict):
        return f"Error: arguments for {name} must be a dictionary."

    schema = next(
        (s["input_schema"] for s in TOOL_SCHEMAS
         if s["name"] == name),
        None
    )

    if schema is None:
        return f"Error: no schema found for '{name}'."

    properties = schema["properties"]
    required = schema["required"]

    for key in required:
        if key not in args:
            return f"Error: missing required argument '{key}'."

    for key in args:
        if key not in properties:
            return f"Error: unexpected argument '{key}'."

    for key, value in args.items():
        if properties[key].get("type") != "string":
            return f"Error: unsupported schema type for '{key}'."

        if not isinstance(value, str):
            return f"Error: argument '{key}' must be a string."

    try:
        return fn(env, **args)
    except TypeError as e:
        return f"Error: bad arguments for {name}: {e}"

