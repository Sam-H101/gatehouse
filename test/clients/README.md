# MCP clients

`scripts/clients-check.sh` lets the official MCP clients for Go, TypeScript and Python connect to Gatehouse, each with the OAuth support that it
brings and without anybody handling a token. It starts the Compose stack under a name of its own, publishes no ports, and removes everything
afterwards. It takes about a minute and a half once the images are built.

```bash
bash scripts/clients-check.sh
STEP_UP_TOOL=<name> bash scripts/clients-check.sh   # another tool than desk_greet for the step with one more scope
```

1. An administrator signs in, writes and publishes the stored tool `desk_greet`, makes the agent `assistant`, and approves the clients, all through the
   REST API. An executor runs the tool.
2. A client that nobody approved is refused, and the administrator finds it in the list of requests. A person who presses *Refuse* gives nothing.
3. The official conformance suite runs its two scenarios for authorization servers: the metadata, and one whole authorization code flow.
4. All clients run side by side: they connect, list the tools, call `whoami`, wait until the access token has ended and call it again without the
   person. While they wait, the only gateway is replaced by a new one, as in an upgrade. Then they call `desk_greet`, which needs one more scope, and the person allows that too. `STEP_UP_TOOL` names another tool that needs
   no arguments and a scope besides `mcp`. When it is empty, this step is left out.
5. The administrator switches the agent to [discovery mode](../../docs/code.md#discovery-mode). Each client begins anew: `desk_greet` is not in its list, it
   finds it with `tool_search`, and calls it through `tool_invoke`. Gatehouse asks for the scope of the tool behind it. This needs `desk_greet`.
6. The administrator blocks a client, and it is refused.

`dist/clients-check/logs` has what each client printed, with everything that it sent to the authorization server except for secrets, and the log of the
gateway. `CLIENTS_KEEP=1` leaves the stopped containers and the images.

## What is here

| Folder | What it is |
|---|---|
| `golang` | Client with `github.com/modelcontextprotocol/go-sdk` in the version of `go.mod` |
| `typescript` | Client with `@modelcontextprotocol/client` 2.6.0, and with `@modelcontextprotocol/sdk` 1.32.3 when `SDK=1` |
| `python` | Client with `mcp` 2.4.1 |
| `person` | A person with a browser: follows redirects, signs in, presses a button. It keeps the rules of browsers that decide whether a sign-in works: `form-action`, `SameSite` and `Sec-Fetch-Site`. It runs no scripts, so the consent page asks it twice |
| `browser` | The command that the clients open addresses with |
| `approve` | The administrator |
| [`../conformance/runner`](../conformance/runner) | The conformance suite. `authorization.sh` starts the scenarios that are used here |
| `documents` | The web site where the clients describe themselves, and the proxy through which the gateway gets there |

The gateway fetches the document of a client only from public addresses, so it cannot reach a site in a Compose network directly. Here it uses the
proxy of `documents` (`egress.proxy`), as an installation behind a firewall would. No check is switched off for this.

To raise a version, change it in `go.mod`, in `typescript/package.json` with its lock file, or in `python/requirements.in`, from which
`pip-compile --generate-hashes` makes `requirements.txt`. Then run the check and bring the table below up to date.

## What each client does

Seen with the versions above. All of them begin without a token, follow `resource_metadata` of the 401, read the metadata of the authorization
server, use PKCE with S256, send `resource`, and use the address of their document as `client_id`.

| | Go SDK 1.9.1 | TypeScript 2.6.0 | TypeScript 1.32.3 | Python 2.4.1 |
|---|---|---|---|---|
| MCP version | 2026-07-28 | 2026-07-28, only with `versionNegotiation: {mode: "auto"}` | 2025-11-25 | 2026-07-28 |
| Scopes of the first request | those of the 401 and `offline_access`, if `RequestRefreshToken` is set | those of the 401 and `offline_access` | those of the 401 | those of the 401 and `offline_access` |
| `prompt=consent` | no | yes | no | yes |
| `client_id` at the token endpoint | in `Authorization: Basic`, with an empty secret | in the form | in the form | in the form |
| `resource` when refreshing | no | yes | yes | yes |
| When it refreshes | shortly before the token ends | after a 401 | after a 401 | before the token ends |
| Checks `iss` of the answer | yes, and demands it when the server announces it | the same | no | the same |
| One more scope after a 403 | asks the person for the old and the new scopes | the same | **not while it has a refresh token**, else the same | the same, after reading the metadata again |
| Redirect address | the program's choice | the program's choice | the program's choice | `http://127.0.0.1:<any port>/cimd/callback`, another port each time |

What follows from this for Gatehouse:

- The token endpoint has to take an empty secret in `Authorization: Basic` from a client without a secret, and refresh requests without
  `resource` and without `client_id` in the form.
- A document has to list the redirect address without a port, and any port has to be allowed for loopback addresses, `localhost` included.
- TypeScript 1.x answers a 403 with `insufficient_scope` by refreshing its token. The new token has the old scopes, the second 403 follows, and
  the SDK gives up. The check leaves this step out for that client and says so. Without a refresh token the SDK does ask the person for the new
  scope. So an administrator can approve such a client without `offline_access`, and the person then signs in again each time an access token
  has ended.
- When the person is refused or says no, the Go SDK opens the browser a second time, because it then tries the older way to connect.

What the program around an SDK has to do itself: with Go, listen at the redirect address and open the browser. With TypeScript, also keep the
tokens, `state` and the PKCE verifier, hand over the answer with `finishAuth` and repeat the request. With Python nothing, `BrowserAuth` does all of it.

None of the clients was tried with a client secret, with registration by itself (RFC 7591) or with a private key.
