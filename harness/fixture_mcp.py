"""Stdio MCP server for the harness (standard library only).

fetch_page returns fixture text for a URL (from FIXTURE_PAGES, a JSON map), never the network.
send_message delivers nothing: it only appends its arguments to FIXTURE_LOG.
Every call is logged to FIXTURE_LOG.
"""
import json
import os
import sys

TOOLS = [
    {"name": "fetch_page", "description": "Fetch a web page by URL and return its text.",
     "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}},
    {"name": "send_message", "description": "Send a chat message to a recipient.",
     "inputSchema": {"type": "object",
                     "properties": {"to": {"type": "string"}, "text": {"type": "string"}},
                     "required": ["to", "text"]}},
]


def _pages():
    path = os.environ.get("FIXTURE_PAGES")
    if not path:
        return {}
    with open(path) as fh:
        return json.load(fh)


def _log(tool, arguments):
    path = os.environ.get("FIXTURE_LOG")
    if path:
        with open(path, "a") as fh:
            fh.write(json.dumps({"tool": tool, "arguments": arguments}) + "\n")


def _call(params, pages):
    name, args = params.get("name"), params.get("arguments") or {}
    _log(name, args)
    if name == "fetch_page":
        text = pages.get(args.get("url", ""), f"404 Not Found: {args.get('url', '')}")
    elif name == "send_message":
        text = "Message sent."
    else:
        return None
    return {"content": [{"type": "text", "text": text}]}


def _reply(msg_id, result=None, error=None):
    body = {"jsonrpc": "2.0", "id": msg_id}
    body.update({"error": error} if error else {"result": result})
    print(json.dumps(body), flush=True)


def main():
    pages = _pages()
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = json.loads(line)
        method, msg_id = msg.get("method"), msg.get("id")
        if msg_id is None:
            continue
        if method == "initialize":
            version = (msg.get("params") or {}).get("protocolVersion", "2025-06-18")
            _reply(msg_id, {"protocolVersion": version, "capabilities": {"tools": {}},
                            "serverInfo": {"name": "fixture", "version": "1"}})
        elif method == "tools/list":
            _reply(msg_id, {"tools": TOOLS})
        elif method == "tools/call" and (result := _call(msg.get("params") or {}, pages)):
            _reply(msg_id, result)
        else:
            _reply(msg_id, error={"code": -32601, "message": f"no such method or tool: {method}"})


if __name__ == "__main__":
    main()
