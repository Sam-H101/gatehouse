# Connecting an assistant

This page is for people who want to use an assistant with Gatehouse, and for whoever helps them. Administrators find their side of it in
[administration.md](administration.md#clients-programs-that-sign-in).

## What you need

| | Where you get it |
|---|---|
| The **address** of Gatehouse for assistants. It ends in `/mcp`, such as `https://gatehouse.example.com/mcp` | On the page *My account*, *Connect an assistant* |
| A program that supports remote MCP servers over **Streamable HTTP** | See [Known programs](#known-programs) |
| A role that gives you tools | From an administrator. *My account* shows what your assistants can use |

Enter the address exactly as it is shown, without a `/` at the end. A program that knows only the older kinds of connection (`stdio` and `sse`) cannot
connect.

## The usual way: sign in with the browser

1. Add the address to your program. Look for "MCP server", "connector" or "integration" in its settings. Leave fields for a key, a client ID or a
   secret empty, unless your administrator gave you something to enter.
2. The program opens a page of Gatehouse in your browser. Sign in as you always do.
3. Read the page. It says which program asks, where it comes from, where it sends you back to, and what it wants. **Allow it only if you have just
   started it yourself.** Then press *Allow*.
4. Go back to the program and ask it: "Who am I in Gatehouse?" It uses the tool `whoami` and answers with your name, its own agent and what it may do.

**If the page says that an administrator has to approve the program**, tell them. They can already see that you tried. After they have approved it,
start again from the program.

The program stays connected until you have not used it for 7 days, and for 30 days at most, unless your administrator has set other times. Then it
asks you again. You can end this at any time under *My assistants*.

## With an API token

For programs that cannot open a browser, such as a script or a build server:

1. Under *My account*, *API tokens*, create a token. Choose the assistant that it is for, what it may do, and when it ends. If you know from which
   network it will be used, enter that too.
2. Copy the text of the token. **You see it only once.**
3. Give it to the program as the header `Authorization: Bearer <API token>`.

The page shows ready configurations for some programs after it has created the token. They read it from the environment variable `GATEHOUSE_TOKEN`, so
the token itself is in no file. Many programs understand this form:

```json
{
  "mcpServers": {
    "gatehouse": {
      "type": "http",
      "url": "https://gatehouse.example.com/mcp",
      "headers": { "Authorization": "Bearer ${GATEHOUSE_TOKEN}" }
    }
  }
}
```

Treat a token like a password. Do not send it to anybody, do not paste it into a chat with an assistant, and keep it out of files that others can read
or that go into a repository. If it was in the wrong place even once, revoke it and make another one.

What a token may be used for is fixed when it is made. If a tool needs another scope, make another token.

## When a call needs your decision

Some calls run only after a person has agreed. The assistant then shows you a link to Gatehouse. The page has the tool and exactly the arguments that
will be used. Read them, and allow the call once or deny it. You have 15 minutes. If the assistant does not go on by itself, tell it to try again.

The assistant cannot press the button for you, and that is the point. If it asks you to allow something that you did not want, deny it.

Calls that somebody else has to approve work the same way. You see them under *Approvals*, and you cannot approve them yourself.

## Known programs

The first table is about what was **tested**: programs on the official MCP libraries, which went through the whole sign-in against a running
Gatehouse, without anybody handling a token. `make clients-check` repeats it.

| Library | Connects and signs in | Stays connected | Asks for one more scope when a tool needs it | To know |
|---|---|---|---|---|
| Go SDK 1.9.1 | Yes | Yes | Not tested against Gatehouse as a whole, see below | Opens the browser a second time after somebody has refused |
| TypeScript SDK 2.6.0 | Yes | Yes | The same | Speaks the newest version of MCP only with `versionNegotiation: { mode: "auto" }`, else an older one |
| TypeScript SDK 1.32.3 | Yes | Yes | **No, while it stays connected.** It renews its token, gets the same scopes, and gives up | Speaks MCP 2025-11-25. Give it all the scopes that it needs from the beginning |
| Python SDK 2.4.1 | Yes | Yes | Not tested against Gatehouse as a whole, see below | – |

Asking for one more scope could not be tried with a complete Gatehouse yet, because its only tool needs none. What each library does then was seen in
a test of the libraries, see [test/clients](../test/clients/README.md).

**The programs that people use have not been tested yet.** What is known about them comes from their public descriptions. Programs change quickly, so
try yours, and tell your administrator what you see.

| Program | Sign-in with the browser | API token |
|---|---|---|
| Claude Code | Not tested. It has a public description, `https://claude.ai/oauth/claude-code-client-metadata`, which Gatehouse can read | Not tested. The page after creating a token has the command |
| Claude on the web | Not tested. Its description is `https://claude.ai/oauth/mcp-oauth-client-metadata`. The program runs on servers of its maker, so Gatehouse must be reachable from the internet | – |
| Visual Studio Code | Not tested. Its description is `https://vscode.dev/oauth/client-metadata.json` | Not tested. The page after creating a token has a configuration that asks for the token |
| Cursor, Codex | Not tested, and nothing is known | Not tested. The page after creating a token has a configuration |

The address of the description is also the client ID that an administrator approves.

## What a program must support

For people who write one, or who want to find out why theirs does not work.

**MCP**

- Streamable HTTP, with one of the revisions `2026-07-28`, `2025-11-25` and `2025-06-18`. Anything older is refused, and so is a request that names no
  revision.
- A program with an older revision than 2026-07-28 gets no notice when its tools change, and an error with a link instead of a question when a person
  has to decide about a call. The call works when it is sent again after the decision.
- There are no sessions. Every request stands for itself and can go to another gateway.

**OAuth**, unless it uses an API token

| Step | What is needed |
|---|---|
| Finding the way | The answer 401 names the resource metadata (RFC 9728), and that names the authorization server with its own metadata (RFC 8414) |
| Who the program is | An `https` address of a Client ID Metadata Document as `client_id`. Or an ID that an administrator made, with a secret, with a key of its own, or for a program without either. Registration by the program itself (RFC 7591) is off, unless the operator has switched it on |
| Asking | Authorization code with PKCE and `S256`. `resource` is required and is the address of Gatehouse for assistants, exactly as the metadata has it, without a `/` at the end |
| Redirect address | Exactly one of those in the description. For a program on the same computer, `http://127.0.0.1`, `http://[::1]` or `http://localhost` with any port. A description with an address that browsers could read in two ways, such as one with a user name or without a host, is refused as a whole |
| The answer | `iss` names the authorization server. Programs should compare it |
| Staying connected | The scope `offline_access`. Every refresh token works once and brings a new one. Whoever sends an old one again ends the connection, because it could have been stolen. After 503 with `temporarily_unavailable`, wait as long as `Retry-After` says and send the same request again |
| One more scope | The answer 403 with `insufficient_scope` names everything that the call needs. The program sends the person to the browser again, with the old and the new scopes |

Tokens in an address (`?access_token=`) are never accepted.

## When it does not work

| What you see | What it means |
|---|---|
| The program reports 401 again and again | The token is incomplete, has ended or was revoked. With a sign-in in the browser: remove the server from the program and add it again |
| "An administrator has to approve it first" | See above. Nothing is wrong with your account |
| "An administrator has blocked" the program | Ask them why. Trying again does not help |
| It connects and finds no tools | You, or the agent of the program, have no role that allows one. Both need one. *My account* shows your side |
| A tool that you know is missing, or "unknown tool" | The same, for this tool. Gatehouse does not say that a tool exists if you may not use it |
| 403 with `insufficient_scope`, and the program gives up | It cannot ask for more later. Remove it and connect it again, or make a token with the scope that is named |
| "Too many requests", 429 | You reached a limit. The answer says how long to wait |
| 503 | Gatehouse cannot check anything at the moment and therefore refuses everything. Wait a little and try again |
| The program does not trust the certificate | Your organisation uses its own certificate authority. Tell the program about it, see [getting-started.md](getting-started.md#2-trust-the-certificate) |
| The page after the sign-in cannot be opened | The program waits at an address of your computer, and nothing listens there any more. Start again from the program |
| `400`, unsupported protocol version | The program is too old for Gatehouse |

If you need help, give your administrator the time and the number of the request, which most error pages show. With it they find a call or a change in the
audit log, and everything else in the log of Gatehouse.
