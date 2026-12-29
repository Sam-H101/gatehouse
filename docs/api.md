# REST API

The REST API under `/api/v1` does everything that the administration pages do, except for one thing: it does not decide on calls that wait for
a person, and so it cannot switch off that somebody is asked either. It is for scripts and tools that automate the administration. Apps do not use it, they use `/mcp`.

This page explains how to sign in, what holds for every request, and shows five complete examples. The exact description of every operation is
the OpenAPI 3.1 document. An installation serves its own at `/api/v1/openapi.json` to every caller that it knows, and the repository has it
as [api/openapi.json](../api/openapi.json).

## Authentication

Send an API token with every request:

```text
Authorization: Bearer <API token>
```

Two things decide what the token can do here:

1. **The scope `admin`.** Without it, every request gets 403 with the kind `missing_scope`. Only an administrator can give this scope, and only to
   an API token. The access tokens of OAuth clients never have it.
2. **The roles of its agent and its person.** Every token belongs to an agent. If it also belongs to a person, both need a role that allows the
   operation. The token of a headless agent stands for the agent alone, and only the agent's roles count.

A person makes the first token, signed in as an administrator, on the page *My account*. The token is shown once. After that, a token for a
headless agent can come from the API itself (`POST /tokens`). The command `gatehouse token create` cannot give the scope `admin`.

For a script that runs without a person, make a headless agent of its own with a role that allows no more than the script needs:

| Area | Reading | Changing |
|---|---|---|
| People, groups, agents and their warnings, projects | `admin:read` or `admin:access` | `admin:access` |
| Roles and bindings | `admin:read` or `admin:access` | `admin:access` |
| Simulations, explanations, the matrix | `admin:read` | |
| API tokens of others | `admin:read` or `admin:tokens` | `admin:tokens` |
| OAuth clients, their requests and consents | `admin:read` or `admin:clients` | `admin:clients` |
| Workspaces, repositories and connectors, with their operations and documents | `admin:read` or `admin:tools` | `admin:tools` |
| The shares for new workspaces | `admin:tools` | |
| Asking for a sync of a repository | | `admin:tools` or `admin:maintenance` |
| The files of a workspace and its trash | `tool:call` for the tool `files_*` that does the same | `tool:call`, in the same way |
| Collections of stored code | `admin:read`, `admin:tools`, `code:read` or another right to the code in them | `admin:tools`, for a person |
| Versions of stored code | `code:read` for what is published. `admin:read`, `code:write`, `code:review` or `code:publish` for all of them | `code:write`, for a person |
| What the checks say about a version | `code:write`, `code:review` or `code:publish` | |
| Steps of a version, such as submitting, approving and publishing | | `code:write`, `code:review` or `code:publish`, as [the step](architecture.md#stored-code) wants it, for a person |
| Test cases of stored code | `code:write`, `code:review` or `code:publish` | `code:write`, for a person |
| Checks of a draft and test runs | | `code:write`, for a person |
| Signatures of stored code | `admin:maintenance` | `admin:maintenance`, for a person |
| Audit log | `audit:read` | |
| Dashboard, settings | `admin:read` | |
| Signing keys | `admin:read` or `admin:maintenance` | `admin:maintenance` |
| Checking a day of the audit log | | `admin:maintenance` |
| Calls that wait for a person | `admin:approvals` for those of others | not possible here |
| Own account, below `/me` | `account:manage`, with the session of a browser | the same |

Nobody can sign in with a browser at the MCP server of a connector over this API. A program can prepare such a connector, see in `sign_in` whether somebody is signed in, and sign out
with `DELETE /connectors/{slug}/sign-in`: see [mcp-servers.md](mcp-servers.md#over-the-rest-api).

A [standing permission](administration.md#not-to-be-asked-each-time) lets an agent use a tool without asking the person each time. `GET /approvals/standing` lists those of the person for whom the token acts, and
`DELETE /approvals/standing/{id}` ends one, so that the next call asks again. No right is needed for that. The token of an agent sees and ends only what this person has allowed this agent. There is no operation that makes one or changes how long it lasts: that takes the person, in the
browser, on the page of a call. How long a role lets them do so is `remember_days` in its grants.

"For a person" means that the token acts for one. An agent on its own changes no code, whatever its roles say: see [code.md](code.md).

The lists of workspaces, repositories, connectors, collections, items and reviews and the search in code are for everybody and have what the caller
may see. Whoever may see that a workspace or a repository exists (`workspace:read`, `repo:read`), or may use a tool with it, sees it without its
settings. For the files, the roles count as they do for an app: a role that covers some paths only covers no more here. See [files.md](files.md).

So `admin:read` alone shows the whole administration apart from the audit log, the files, and the test cases and signatures of stored code. The text
of a token and the secret of a client are never shown again, not even to an administrator.

Nobody can give away more than they have. An agent that gives a role to others therefore has to hold everything that this role allows, and a
token with the scope `admin` can only be made by a holder of the role `administrator`. Everything below `/me` is for a person at a browser. A
token is refused there, also one that acts for the person: it must not be able to make itself another one.

What a token makes stays within its own limits. A token that it makes through `POST /tokens` ends no later, has no scope that it lacks and works from no other networks. So a script that gives out tokens for
`mcp` needs a token with the scopes `admin` and `mcp`, and a life that is long enough. It cannot make a client for a headless agent: a person does that.

Treat the token like the password of an administrator. Give it a short life, and the networks from which it will be used. Do not write it on a
command line, where other users of the machine can see it.

**Browser sessions.** The pages of Gatehouse call the same API with the session of the browser. Such a request needs the token of its page in the
header `X-Form-Token` for everything but reading. This is not meant for scripts. A request with a session and an `Authorization` header is refused.

## Conventions

**Requests are strict.** A body is one JSON object, sent as `application/json` in UTF-8. An unknown member, an unknown parameter, a name that is
there twice, null where nothing can be taken away, and an empty parameter are errors. Nothing is ignored, so a typing mistake cannot look like a
success. Ids are written in lower or upper case with hyphens, and in no other form. Times follow RFC 3339, such as `2026-12-31T08:00:00Z`. In an address,
write the `+` of an offset as `%2B`. Durations are seconds and say so in their name: `life_seconds`.

**Answers can grow.** Later versions can add members to answers, so ignore those that you do not know. A member without a value is left out. For
a role or a binding, a missing `project` means **everywhere**, not "unknown".

| Method | What it does | Answer |
|---|---|---|
| `GET` | Reads | 200 |
| `POST` | Creates something, or asks for something to be done | 201 with the new thing and its address in `Location`; 200 or 204 when nothing is created |
| `PATCH` | Changes the members that are in the body and leaves all others. Null takes a member away where the description allows it. A list replaces the whole old list | 200 with the new state; 204 for a person |
| `PUT` | Puts a person into a group. Doing it again changes nothing | 204 |
| `DELETE` | Removes, revokes or ends | 204, or 200 with what came of it, such as the number of sessions that ended |

**Changes at the same time.** A change to a role needs the header `If-Match` with the `revision` that you have read, in quotation marks. If
somebody else was faster, you get 409 and nothing happens: read the role again and decide again. For an agent, a group, a project or a client, the
members that your `PATCH` does not name keep the values that they have at that moment. If somebody else changes the same thing while the request runs,
you get 409 as well, and can send it again.

**Lists** come in pages. `limit` is 50 unless you say otherwise, and at most 200. If the answer has `next`, there may be more: send its value as
`cursor`, with the same other parameters. The last page can be empty. `search` looks for a part of a name, slug or address, so compare the result
with what you want. The name of a role is unique within its project only, and several people can have the same e-mail address. The examples below
use these two functions. The first prints every item of a list, one in each line. The second prints the id of the only item that meets a condition, and
fails when there is none or more than one:

```sh
each() { # each '/users?limit=200'
  local next= page
  while page=$(curl -K gatehouse.curl "$API$1${next:+&cursor=$next}") && jq -c '.items[]' <<<"$page"; do
    next=$(jq -r '.next // empty | @uri' <<<"$page")
    [ -n "$next" ] || return 0
  done
  printf '%s\n' "$page" >&2
  return 1
}
one() { # each '/roles?search=connect' | one '.name == "connect"'
  jq -rs "map(select($1)) | if length == 1 then .[0].id else error(\"\(length) items meet the condition\") end"
}
```

**Client ids in the query.** The id of an OAuth client can be a web address. Where an operation needs one, it is the parameter `client_id` and not a part
of the path: `DELETE /client-requests?client_id=…`.

**Limits.** `limits.requests_per_minute` counts the requests of each caller, together with those to the web pages. On top of that, one caller can have
10 requests running at once on each gateway, and only 2 of them can be exports or checks of the audit log. A caller is a person with their browser and all
of their tokens, or an agent that works on its own. What is too much gets 429 with `Retry-After`. A body can have 64 KiB, that of a role more. A
request ends after 30 seconds, one that reads a document or the tools of an MCP server for a connector after 2 minutes, a check of the audit log after
10 minutes and an export after 30 minutes.

Searches in the audit log and exports share a part of the connections to the database, so that they cannot hold up the calls of tools. When many people
search at once, a request waits a few seconds for its turn and then gets 503 with `Retry-After`. A short time (`from` and `to`) makes a search fast.

**Repeating requests.** `Idempotency-Key` is refused with 400 where something is created. To answer the same request again with the same token or client
secret, Gatehouse would have to store the secret, and it keeps only a hash. After a broken answer, look into the list. If a token or a client is there and
its secret did not reach you, delete it and create another one.

**Nothing is cached.** Every answer has `Cache-Control: no-store`. The header `X-Request-Id` names the request. The events that it caused have the same id in the
audit log: `GET /audit/events?request=…`. What changes something has two events there, one with the status `started` and one with the end. `GET /audit/events/{id}`
names the other one of the two as `other_id`. A start with `"open":true` has no end in the log. Reading the tools of an MCP server has four: two of
`tools.connector.test`, because Gatehouse signs in there, and two of `tools.import.create` when it has an answer to keep.

## Errors

An error is a problem document (RFC 9457, `application/problem+json`):

```json
{
  "type": "about:blank",
  "title": "Bad Request",
  "status": 400,
  "detail": "\"scopes\" is missing",
  "kind": "invalid",
  "field": "scopes",
  "request_id": "019b0a4e-5c1d-7e52-a3a4-0c52d3a1f0b7"
}
```

Decide by `kind`. `detail` is for people, and its words can change. `field` names a member of the body (`grants/0/action` is the action of the first
grant), a parameter or a header.

| Kind | Status | What to do |
|---|---|---|
| `invalid` | 400, 405, 415 | Correct the request. For 405, `Allow` lists the methods of the address |
| `unauthenticated` | 401 | The token is missing, wrong, expired or revoked, or it is used from a network that it does not allow |
| `forbidden` | 403 | The roles of the agent or of the person do not allow this, or you would give away more than you have |
| `missing_scope` | 403 | The token does not have the scopes in `scopes` |
| `needs_sign_in` | 403 | Only with a browser session: the person has to sign in again. Tokens never get this |
| `not_found` | 404 | It is not there, or you may not see it. The two are never told apart |
| `conflict` | 409 | A name is taken, the revision is old, or what is stored does not allow the change. Read again before you repeat |
| `too_large` | 413 | The body is too large |
| `limited` | 429 | Wait for `Retry-After` seconds, then repeat |
| `internal` | 500 | A fault of Gatehouse. Give the `request_id` to whoever runs it |
| `unavailable` | 503 | A part of Gatehouse does not answer. A change was not made. Repeat after `Retry-After` seconds |
| `timeout` | 504 | It took too long. A change may have been made: look before you repeat |

A proxy in front of Gatehouse can answer with errors of its own, which have no `kind`.

## Examples

The examples need curl 7.82 or newer, `jq` and `bash`. Put the token into a file that only you can read, together with the options that all requests
share. `fail-with-body` makes curl end with an error for every status from 400 on, and still print the problem document:

```sh
API=https://gatehouse.example.com/api/v1
umask 077
read -rsp 'API token: ' TOKEN
printf 'silent\nshow-error\nfail-with-body\nheader = "Authorization: Bearer %s"\n' "$TOKEN" > gatehouse.curl
```

In a script, `set -euo pipefail` at the beginning makes it stop at the first error.

See whether the token works. The document of the API needs no role:

```sh
curl -K gatehouse.curl "$API/openapi.json" | jq -r .info.version
```

### 1. Create an agent for a nightly job

The job runs without a person, so its agent is headless. The agent gets a role in one project, and a token that works for 30 days and from one
network. The role `handbook-reader` exists already and belongs to no project, so it can be used in every one:

```sh
AGENT=$(curl -K gatehouse.curl "$API/agents" --json @- <<JSON | jq -r .id
{"slug": "nightly-report", "name": "Nightly report", "description": "Writes the report of the day", "headless": true}
JSON
)
ROLE=$(each '/roles?search=handbook-reader' | one '.name == "handbook-reader" and .project == null')
PROJECT=$(curl -K gatehouse.curl "$API/projects/docs" | jq -r .id)

curl -K gatehouse.curl "$API/bindings" --json @- <<JSON
{"role": "$ROLE", "project": "$PROJECT", "kind": "agent", "subject": "$AGENT"}
JSON

curl -K gatehouse.curl "$API/tokens" --json @- <<JSON | jq -r .text > nightly-report.token
{"name": "Nightly report", "agent": "$AGENT", "scopes": ["mcp", "repo:read"], "networks": ["192.0.2.0/24"], "life_seconds": 2592000}
JSON
```

`text` in the last answer is the token. It is never shown again. Then ask what the job can do now, without running anything:

```sh
curl -K gatehouse.curl "$API/simulations" --json @- <<JSON | jq '{allowed, text}'
{"agent": "$AGENT", "resource": "tool/repo_search", "project": "$PROJECT", "args": {"repo": "handbook"}}
JSON
```

### 2. Change what a role allows

`grants` replaces the whole list, so send all grants that the role should have afterwards. `If-Match` makes sure that nobody changed the role after you
have read it:

```sh
ROLE=$(each '/roles?search=handbook-reader' | one '.name == "handbook-reader" and .project == null')
curl -K gatehouse.curl "$API/roles/$ROLE" > role.json
jq .grants role.json
REVISION=$(jq .revision role.json)

curl -K gatehouse.curl -X PATCH -H "If-Match: \"$REVISION\"" "$API/roles/$ROLE" --json @- <<JSON | jq '{revision, grants}'
{
  "grants": [
    {"action": "tool:call", "resource": "tool/repo_*", "where": {"repo": "handbook"}, "limits": {"per_minute": 60}},
    {"action": "tool:call", "resource": "tool/whoami"}
  ]
}
JSON
```

The change counts for everybody with the role within about a second. `GET /bindings?role=…` shows who that is.

### 3. Somebody leaves

Disabling a person ends their sessions, revokes what they allowed OAuth clients, and stops their API tokens. The tokens would work again if
somebody enabled the person later, so revoke them as well, and take away the roles:

```sh
PERSON=$(each '/users?search=bob@example.com' | one '.email == "bob@example.com"')
curl -K gatehouse.curl -X PATCH "$API/users/$PERSON" --json '{"active": false}'

each "/tokens?user=$PERSON" | jq -r .id | while read -r TOKEN_ID; do
  curl -K gatehouse.curl -X DELETE "$API/tokens/$TOKEN_ID"
done
each "/bindings?subject=$PERSON" | jq -r 'select(.configured | not) | .id' | while read -r BINDING; do
  curl -K gatehouse.curl -X DELETE "$API/bindings/$BINDING"
done
```

A binding that is `configured` comes from `auth.administrators` in the configuration and can only be removed there. Roles that come through a group
end with the membership: `GET /users/{id}` lists the groups.

### 4. Approve an OAuth client

When somebody tries to connect with a client that nobody has approved, Gatehouse refuses it and keeps a request. List the requests:

```sh
each '/client-requests?limit=200' | jq -r '"\(.attempts)\t\(.last_seen)\t\(.client_id)"'
```

An id that is a web address belongs to a client with a document of its own (`"kind": "metadata"`). Any other id in this list belongs to a client that registered
itself (`"kind": "registered"`). Approve the client and link it to an agent. Whoever runs the client can then do what the agent and the person who signs in
are both allowed to do:

```sh
AGENT=$(curl -K gatehouse.curl "$API/agents/example-assistant" | jq -r .id)
CLIENT=$(curl -K gatehouse.curl "$API/clients" --json @- <<JSON | jq -r .id
{
  "kind": "metadata", "client_id": "https://assistant.example.com/client.json", "name": "Example assistant",
  "agent": "$AGENT", "approved": true, "scopes": ["mcp", "repo:read"]
}
JSON
)
```

To stop it later without deleting it, take the approval back. Everybody who uses the client is signed out of it at once:

```sh
curl -K gatehouse.curl -X PATCH "$API/clients/$CLIENT" --json '{"approved": false}' | jq '{name, approved}'
```

### 5. Check and export yesterday's audit log

The check compares the events of a day with their signed checkpoints. The export has one JSON object in each line, the oldest event first, at most a
million:

```sh
DAY=$(date -u -d yesterday +%F)
TODAY=$(date -u +%F)

curl -K gatehouse.curl "$API/audit/verifications" --json @- <<JSON | jq -e '.findings == []'
{"day": "$DAY"}
JSON

curl -K gatehouse.curl "$API/audit/export?from=${DAY}T00:00:00Z&to=${TODAY}T00:00:00Z" > "audit-$DAY.jsonl" || echo 'The export is not complete.'
tail -n 1 "audit-$DAY.jsonl"
```

`jq -e` ends with an error when there are findings. The last line of the file is not an event: it says how the export ended. If it is missing, or curl ends
with an error, the file is not complete. It also says `"complete":false` when a role forbids the caller to read the log of some projects, and names them
under `left_out_projects`. `GET /audit/events` has the same member. A slow receiver is no problem as long as it takes everything within the 30 minutes. If it
stops reading or goes away, the event of the export in the log has the reason `receiver_gone`. Export a shorter time then, or look at the time limits of a
proxy in between. The export and the check are events in the log as well. The members of a line are those of
`GET /audit/events/{id}`, except that `duration_us`, in microseconds, takes the place of `duration_seconds`, and that `open` and `other_id` are missing: the
archive and the event stream have the same lines.

The filters of `GET /audit/events` work for the export too. To see what was denied to one agent:

```sh
each "/audit/events?agent=$AGENT&decision=deny&from=${DAY}T00:00:00Z" | jq -r '"\(.occurred_at)\t\(.tool // .action)\t\(.reason)"'
```

`GET /audit/events/{id}/explanation` then says which grant decided, and whether the policy has changed since. It shows what is in the event, so it needs
`audit:read` for its project as well, and is written into the log like every other reading.
