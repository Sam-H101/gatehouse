"""Connects to a Gatehouse with the OAuth support of the official Python SDK.

The variables and the steps are those of ../golang/main.go. The SDK opens the browser and waits for the answer itself.
"""

import os
import sys
from urllib.parse import parse_qsl

import anyio
import httpx2
from mcp import Client
from mcp.client.oauth import BrowserAuth
from mcp.client.streamable_http import streamable_http_client

MCP_URL = os.environ["MCP_URL"]
CLIENT_ID = os.environ["CLIENT_ID"]
SECRET = {"code", "code_verifier", "refresh_token", "client_secret", "client_assertion"}


class Seen:
    """What the SDK sends to the authorization server, without what is secret."""

    def __init__(self) -> None:
        self.life = 0
        self.grants = {"authorization_code": 0, "refresh_token": 0}

    async def oauth(self, response: httpx2.Response) -> None:
        request = response.request
        form = dict(parse_qsl(request.content.decode()))
        shown = " ".join(sorted(name if name in SECRET else f"{name}={value}" for name, value in form.items()))
        scheme = request.headers.get("authorization", "none").split(" ")[0]
        print("sent", request.method, request.url.path, "{" + shown + "}", "authorization:", scheme, "->", response.status_code)
        if "grant_type" in form and response.is_success:
            await response.aread()
            token = response.json()
            print(f"got token: expires_in={token['expires_in']} scope={token.get('scope')!r} refresh_token={'refresh_token' in token}")
            self.life = token["expires_in"]
            self.grants[form["grant_type"]] += 1

    async def mcp(self, response: httpx2.Response) -> None:
        if response.status_code in (401, 403):
            print("got", response.status_code, response.headers.get("www-authenticate"))


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


async def call(client: Client, tool: str, arguments: dict | None = None) -> tuple[str, str | None]:
    result = await client.call_tool(tool, arguments or {})
    text = "".join(getattr(part, "text", "") for part in result.content)
    expect(not result.is_error, f"{tool}: {text}")
    return text, (result.structured_content or {}).get("client_id")


async def whoami(client: Client, step: str) -> None:
    text, client_id = await call(client, "whoami")
    expect(client_id == CLIENT_ID, f"{step}: the server takes us for {client_id}")
    print(f"ok {step}: {text}")


async def run() -> None:
    seen = Seen()
    auth = BrowserAuth(
        "Python SDK",
        client_metadata_url=CLIENT_ID,
        http_client_factory=lambda: httpx2.AsyncClient(event_hooks={"response": [seen.oauth]}),
    )
    # Client(MCP_URL, auth=auth) is all that a program needs. This is the same with a look at the answers.
    http = httpx2.AsyncClient(auth=auth, timeout=httpx2.Timeout(30, read=300), event_hooks={"response": [seen.mcp]})
    async with http, Client(streamable_http_client(MCP_URL, http_client=http)) as client:
        about = client.server_info
        print(f"ok connect: {about.name} {about.version}, MCP {client.protocol_version}")
        names = [tool.name for tool in (await client.list_tools()).tools]
        expect("whoami" in names, f"whoami is not among the tools {names}")
        print("ok list tools:", " ".join(names))
        await whoami(client, "whoami")
        expect(seen.grants["authorization_code"] == 1, f"the person was asked {seen.grants['authorization_code']} times")

        if os.environ.get("REFRESH") == "yes":
            await anyio.sleep(seen.life + 7)  # the server allows clocks to differ by 5 seconds
            await whoami(client, "refresh")
            expect(seen.grants == {"authorization_code": 1, "refresh_token": 1}, f"refresh: {seen.grants}")
        if tool := os.environ.get("STEP_UP_TOOL"):
            arguments = {}
            if os.environ.get("DISCOVERY") == "yes":  # the tool is not in the list, but can be found
                text, _ = await call(client, "tool_search", {"query": tool})
                expect(tool not in names and tool in text, f"search: the tools are {names}, and {tool} is found with {text}")
                print("ok search: finds", tool)
                tool, arguments = "tool_invoke", {"tool": tool, "arguments": {}}
            text, _ = await call(client, tool, arguments)
            expect(seen.grants["authorization_code"] == 2, f"step-up: {seen.grants}")
            print(f"ok step-up: {text}")


async def main() -> None:
    with anyio.fail_after(240):
        await run()


def reasons(error: BaseException) -> str:
    if isinstance(error, BaseExceptionGroup):
        return "; ".join(reasons(inner) for inner in error.exceptions)
    return f"{type(error).__name__} {error}"


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    try:
        anyio.run(main)
    except Exception as error:
        print("FAILED", reasons(error))
        sys.exit(1)
