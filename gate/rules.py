"""Which tool calls taint a session, which are held after taint, and which are always held."""
import re

from gate import bash
from gate.paths import is_inside, persistence_reason, resolve

WEB_TOOLS = frozenset({"WebFetch", "WebSearch"})
WRITE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path",
               "NotebookEdit": "notebook_path"}
READ_TOOLS = {"Read": "file_path", "Grep": "path", "Glob": "path"}
MCP_WRITE_WORDS = ("send", "post", "write", "create", "update", "delete", "remove", "push",
                   "upload", "publish", "comment", "message", "reply", "share", "invite",
                   "transfer", "pay", "submit", "set", "put", "edit")
SETTINGS_FILE = re.compile(r"\.claude/settings(\.local)?\.json", re.IGNORECASE)
SETTINGS_NAMES = frozenset({"settings.json", "settings.local.json"})


def _is_untrusted_mcp(tool, cfg):
    return tool.startswith("mcp__") and tool not in cfg.trusted_mcp


def _target(tool, tool_input, keys, cwd, cfg):
    value = tool_input.get(keys.get(tool, ""), "")
    return resolve(value, cwd, cfg.home) if isinstance(value, str) and value else None


def taint_source(tool, tool_input, cwd, cfg):
    """Why this call brings untrusted text into the session, or None."""
    if tool in WEB_TOOLS:
        return tool
    if _is_untrusted_mcp(tool, cfg):
        return tool
    if tool == "Bash":
        return bash.fetch_reason(tool_input.get("command", ""))
    target = _target(tool, tool_input, READ_TOOLS, cwd, cfg)
    if target is not None:
        for root in cfg.untrusted_paths:
            if is_inside(target, resolve(root, cwd, cfg.home)):
                return f"{tool} under untrusted path {root}"
    return None


def _mcp_writes(tool):
    action = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", tool.split("__")[-1])
    words = {w.removesuffix("s") for w in re.findall(r"[a-z]+", action.casefold())}
    return bool(words & set(MCP_WRITE_WORDS))


def sink_reasons(tool, tool_input, cwd, cfg):
    """Reasons to hold this call in a session that has already read untrusted text."""
    reasons = []
    target = _target(tool, tool_input, WRITE_TOOLS, cwd, cfg)
    if target is not None:
        why = persistence_reason(target, cfg.home)
        if why:
            reasons.append(f"write to {why}")
        if not is_inside(target, resolve(cfg.project_dir, cwd, cfg.home)):
            reasons.append("write outside the project")
    if tool == "Bash":
        cmd = tool_input.get("command", "")
        why = bash.strict_reason(cmd) if cfg.policy == "strict" else bash.pattern_reason(cmd, cwd, cfg.home)
        if why:
            reasons.append(f"shell: {why}")
    if _is_untrusted_mcp(tool, cfg) and (cfg.policy == "strict" or _mcp_writes(tool)):
        reasons.append(f"MCP tool {tool}")
    if tool in WEB_TOOLS and cfg.policy == "strict":
        reasons.append(f"{tool} can carry data out in its URL or query")
    return reasons


def always_ask_reasons(tool, tool_input, cwd, cfg):
    """Reasons to hold this call in any session: it touches the gate's own state or settings."""
    reasons = []
    target = _target(tool, tool_input, WRITE_TOOLS, cwd, cfg)
    if target is not None:
        if is_inside(target, resolve(cfg.state_dir, cwd, cfg.home)):
            reasons.append("write to the gate's state directory")
        if target.name.casefold() in SETTINGS_NAMES and target.parent.name.casefold() == ".claude":
            reasons.append("write to Claude Code settings, where hooks are configured")
    if tool == "Bash":
        cmd = tool_input.get("command", "")
        if bash.mentions(cmd, cfg.state_dir, cfg.home):
            reasons.append("shell command names the gate's state directory")
        if SETTINGS_FILE.search(cmd):
            reasons.append("shell command names Claude Code settings")
    return reasons
