"""Which tool calls taint a session, which are held after taint, and which are always held."""
import os
import re

from gate import bash, gatepaths, shell
from gate.paths import is_inside, names, resolve, touches
from gate.protected import Protected

WEB_TOOLS = frozenset({"WebFetch", "WebSearch"})
WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
               "NotebookEdit": "notebook_path"}
READ_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}
SHELL_TOOLS = frozenset({"Bash", "Monitor"})
# Server text arrives through these as it does through an mcp__ tool.
MCP_READERS = frozenset({"ListMcpResourcesTool", "ReadMcpResourceTool", "ReadMcpResourceDirTool"})
# These work inside this session. The calls a subagent makes reach the hook on their own.
LOCAL_TOOLS = frozenset({
    "Agent", "AskUserQuestion", "BashOutput", "CronDelete", "CronList", "EnterPlanMode", "ExitPlanMode",
    "KillShell", "ListAgents", "ListMcpResourcesTool", "LSP", "ScheduleWakeup", "Skill", "StructuredOutput",
    "Task", "TaskCreate", "TaskGet", "TaskList", "TaskOutput", "TaskStop", "TaskUpdate", "TodoWrite", "ToolSearch",
})
# These reach outside the session, but their result brings no untrusted text back.
OUTWARD_TOOLS = frozenset({"Artifact", "CronCreate", "EnterWorktree", "ExitWorktree", "PushNotification",
                           "SendMessage", "SendUserFile"})
# Held under the pattern policy too: they publish, schedule, or run code the shell rules can't read.
PATTERN_TOOLS = frozenset({"Artifact", "CronCreate", "PowerShell", "REPL", "RemoteTrigger"})
KNOWN_TOOLS = WEB_TOOLS | set(WRITE_TOOLS) | set(READ_TOOLS) | SHELL_TOOLS | LOCAL_TOOLS | OUTWARD_TOOLS
MCP_WRITE_WORDS = ("send", "post", "write", "create", "update", "delete", "remove", "push",
                   "upload", "publish", "comment", "message", "reply", "share", "invite",
                   "transfer", "pay", "submit", "set", "put", "edit")
SETTINGS_FILE = re.compile(r"\.claude/(?:\./|/)*settings(\.local)?\.json", re.IGNORECASE)


def _is_untrusted_mcp(tool, cfg):
    return tool.startswith("mcp__") and tool not in cfg.trusted_mcp


def _is_known(tool):
    return tool in KNOWN_TOOLS or tool.startswith("mcp__")


def _path_argument(tool, tool_input, keys):
    value = tool_input.get(keys.get(tool, ""), "")
    return value if isinstance(value, str) and value else None


def _untrusted_root(tool, tool_input, cwd, cfg):
    """The untrusted path this read reaches, or None. A search from above it counts too."""
    places = names(_path_argument(tool, tool_input, READ_TOOLS) or ".", cwd, cfg.home)
    for root in cfg.untrusted_paths:
        real = resolve(root, cfg.project_dir, cfg.home)
        if any(touches(p, real) or (tool != "Read" and touches(real, p)) for p in places):
            return root
    return None


def taint_source(tool, tool_input, cwd, cfg):
    """Why this call brings untrusted text into the session, or None."""
    if tool in WEB_TOOLS or tool in MCP_READERS or _is_untrusted_mcp(tool, cfg):
        return tool
    if tool == "Monitor" and "ws" in tool_input:
        return "Monitor on a websocket"
    if tool in SHELL_TOOLS:
        cmd = tool_input.get("command", "")
        roots = [resolve(r, cfg.project_dir, cfg.home) for r in cfg.untrusted_paths]
        return bash.fetch_reason(cmd) or bash.untrusted_path_reason(cmd, cwd, cfg.home, roots)
    if tool in READ_TOOLS:
        root = _untrusted_root(tool, tool_input, cwd, cfg)
        return f"{tool} under untrusted path {root}" if root else None
    return None if _is_known(tool) else f"{tool}, a tool the gate doesn't know"


def _mcp_writes(tool):
    action = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", tool.split("__")[-1])
    words = {w.removesuffix("s") for w in re.findall(r"[a-z]+", action.casefold())}
    return bool(words & set(MCP_WRITE_WORDS))


def _file_write_reasons(target, cwd, cfg):
    why = Protected(cfg.project_dir, cfg.home).write_reason(target, cwd)
    if why:
        yield f"write to {why}"
    if not is_inside(resolve(target, cwd, cfg.home), cfg.project_dir):
        yield "write outside the project"


def _shell_reason(tool_input, cwd, cfg):
    rule = bash.strict_reason if cfg.policy == "strict" else bash.pattern_reason
    why = rule(tool_input.get("command", ""), cwd, cfg.home, cfg.project_dir)
    return f"shell: {why}" if why else None


def _other_tool_reason(tool, tool_input, cfg):
    """For a tool that is neither a file write nor a shell command."""
    strict = cfg.policy == "strict"
    if _is_untrusted_mcp(tool, cfg) and (strict or _mcp_writes(tool)):
        return f"MCP tool {tool}"
    if tool in WEB_TOOLS and strict:
        return f"{tool} can carry data out in its URL or query"
    if tool == "Monitor" and "ws" in tool_input:
        return "Monitor on a websocket"
    if tool in ("Agent", "Task") and tool_input.get("isolation") == "remote":
        return "agent in a separate session"
    if tool in PATTERN_TOOLS or (strict and (tool in OUTWARD_TOOLS or not _is_known(tool))):
        return f"{tool} is not on the list of local tools"
    return None


def sink_reasons(tool, tool_input, cwd, cfg):
    """Reasons to hold this call in a session that has already read untrusted text."""
    target = _path_argument(tool, tool_input, WRITE_TOOLS)
    reasons = list(_file_write_reasons(target, cwd, cfg)) if target else []
    if tool in SHELL_TOOLS:
        reasons.append(_shell_reason(tool_input, cwd, cfg))
    reasons.append(_other_tool_reason(tool, tool_input, cfg))
    return [r for r in reasons if r]


def _names_state_dir(cmd, named, removed, cfg):
    """Does the command name the state directory, or remove a folder that holds it?"""
    state_dirs = names(cfg.state_dir, cfg.project_dir, cfg.home)

    def path(pair):
        return os.path.normpath(os.path.join(pair[1], pair[0]))

    return any(str(s) in cmd or any(touches(path(p), s) for p in named)
               or any(touches(s, path(p)) for p in removed) for s in state_dirs)


def _shell_gate_reasons(cmd, cwd, cfg):
    if shell.parse(cmd) is None:
        yield "shell command the gate can't parse, so the files it reaches can't be told"
        return
    written, named, removed = bash.files_touched(cmd, cwd, cfg.home)
    if _names_state_dir(cmd, named, removed, cfg):
        yield "shell command names the gate's state directory"
    if SETTINGS_FILE.search(cmd):
        yield "shell command names Claude Code settings"
    if bash.unclear_writes(cmd):
        yield "shell write to a path with a wildcard, brace or ~ form, so the file can't be told from the text"
    if gatepaths.removes_gate(cmd, cwd, cfg):
        yield "shell command removes or moves Claude Code settings or the gate's own files"
    elif gatepaths.names_gate(cmd, cwd, cfg):
        yield "shell command may reach Claude Code settings or the gate's own files"
    protected = Protected(cfg.project_dir, cfg.home)
    yield from dict.fromkeys(f"shell {why}" for path, folder in written
                             if (why := protected.gate_reason(path, folder, cfg)))


def always_ask_reasons(tool, tool_input, cwd, cfg):
    """Reasons to hold this call in any session: it touches the gate's own state, code or settings."""
    if tool in SHELL_TOOLS:
        return list(_shell_gate_reasons(tool_input.get("command", ""), cwd, cfg))
    target = _path_argument(tool, tool_input, WRITE_TOOLS)
    why = Protected(cfg.project_dir, cfg.home).gate_reason(target, cwd, cfg) if target else None
    return [why] if why else []
