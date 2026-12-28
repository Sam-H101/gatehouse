# API connectors

There are two kinds of connectors. One leads to an HTTP API, and this page is about it. The other one leads to an MCP server, which already offers tools:
see [mcp-servers.md](mcp-servers.md).

A connector for an API turns chosen operations of an internal HTTP API into tools. An app can then read a ticket or look up a customer, without the password
of the ticket system, and without reaching anything else in your network.

This page is for administrators. It explains the idea, sets up the sample API of the Compose stack step by step, shows a role, and says what to do
when it does not work. The same can be done over the [REST API](api.md): look for *Connectors* in its description.

## The idea

| Word | Meaning |
|---|---|
| Connector | One API: its address, how Gatehouse signs in there, and how much it may send and answer |
| Operation | One kind of request to it, such as `GET /v1/tickets/{id}`. You choose which ones there are |
| Tool | An operation that is switched on. Its name is `api_<connector>_<operation>`, such as `api_tickets_get_ticket` |

Three things follow from that:

- **An app can only do what you have chosen.** It fills in the arguments of an operation. It cannot choose the host, the method or another path, and
  an argument that would lead somewhere else is refused.
- **The credential stays in Gatehouse.** Every call uses the same one. No app and no model gets to see it, and nobody can read it on a page, also
  not you. When the API repeats it in an answer, Gatehouse takes it out.
- **The API does not know who asked.** It sees the account of the connector. Who may do what is decided by the roles in Gatehouse, and who did what
  is in the audit log of Gatehouse. So give the connector an account at the API that can do no more than the operations need.

## What you need

- A role with the action `admin:tools` in the project of the connector, or the role `administrator`.
- The address of the API, and an account for Gatehouse there.
- An OpenAPI document of the API, version 3.0, 3.1 or 3.2, as JSON or YAML. Many systems offer it at an address such as `/openapi.json`. Without
  one, you can write operations by hand.
- The role *executor*, because it reads the documents. The setting is [`internal.executor_addr`](configuration.md). Operations that you write by
  hand work without it.

## Step by step, with the sample API

The Compose stack has a small ticket system for trying this out. Start the stack with the profile `tools`, as in
[getting-started.md](getting-started.md#9-add-more-parts), and sign in as `alice@example.com`.

### 1. Find out two things

The sample API is in a private network of Docker, so the connector has to name this network. Ask Docker which one it is:

```sh
docker network inspect gatehouse_apis --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'
```

The API wants a token. It was made when the stack started for the first time:

```sh
cat deploy/compose/secrets/mock-api/token
```

You also need the document, `test/fixtures/mockapi/openapi.yaml` in the repository.

### 2. Create the connector

If you have no project yet, create one under *Projects*, such as `Customer support`. Then open *Connectors*, *New connector*, and stay at *An HTTP API*:

| Field | Value |
|---|---|
| Name | `Ticket system` |
| Short name | `tickets`. Every tool begins with it, and it never changes |
| Project | `Customer support` |
| Address of the API | `https://mock-api:8443` |
| Private networks that it may reach | What Docker said in step 1 |

Press *Create connector*. The next page asks how Gatehouse signs in: stay at *Token in a header*, leave the header `Authorization` and the word
`Bearer`, paste the token, and save.

### 3. Test the connection

Press *Test the connection*. Gatehouse sends one GET to the address of the API and says what came of it. It never shows the answer. For the sample API the status
is 404, because it has nothing at its base address: that is fine, the API was reached. When something is wrong, the page says what to look at. Then follow *Go on to the operations*.

### 4. Import the document

1. Press *Import a document*, choose the file and press *Read the document*.
2. You see all operations with what they do. Look at the column *Effect*: *Only reads*, *Adds or changes*, or *Can delete or overwrite*.
3. Tick `list_tickets`, `get_ticket` and `create_ticket`. *Choose all that only read* ticks the harmless ones at once. In a long document, search
   first: what is ticked stays ticked.
4. Press *Take the chosen ones*.

**Take few.** An app shows every tool to its model, with each question. Ten that fit are better than two hundred.

### 5. Read what a model will read, and switch on

The operations are there, and they are still off. **Open each one before you switch it on.** Its description comes from the document, so somebody
else wrote it, and a model follows what it reads. A good description says what the operation does, when it is the right one, and what it needs.
Correct it with *Edit*.

On the same page you can choose *Fields of the answer that a model gets*. For a ticket, `/id`, `/title` and `/status` may be enough. Whatever you do
not name stays in Gatehouse: that is good for personal data, and it makes answers short.

Then go back to the connector, press *Switch some on*, and choose the three.

### 6. Allow it

A tool that is on can still not be used by anybody. A role decides that, for the person and for the agent. Under *Roles*, make the role
`ticket-helper`:

```json
[
  {
    "action": "tool:call", "resource": "tool/api_tickets_get_*"
  },
  {
    "action": "tool:call", "resource": "tool/api_tickets_list_*"
  },
  {
    "action": "tool:call", "resource": "tool/api_tickets_create_ticket",
    "confirm": "user", "limits": { "per_day": 20 }
  }
]
```

Reading works at once. Before a new ticket is made, the person has to agree, and there can be 20 in a day. Assign the role to the agent and to the
people who shall use it, in the project *Customer support*.

The token or the sign-in of the app needs the scope `api:call` as well. Existing ones do not get it by themselves.

Now ask your app: "Which tickets are open?"

## When the API gets a new version

Import the new document as before. Nothing changes by reading it. The list marks what you already have:

| Mark | Meaning |
|---|---|
| *Here already* | The operation is as it was |
| *Different now* | Its description, its arguments, its answer or its effect are different. Open the differences and read them |
| *No longer in the document* | The API may refuse it from now on. It stays until you switch it off or delete it |

When you tick one that is different and take it, Gatehouse renews its arguments and its answer. Your description, your choice of fields and your
marks stay. Whether it stays on depends on what was different, and the list says it for each one:

- **Its arguments or its answer.** It is off now, because it is not what somebody has looked at. Look at it again and switch it on.
- **Its effect.** When the document now says something worse than what is set here, it is off. Correct the effect with *Edit* before you switch it on. When it
  says something more harmless, it stays on, with the effect that it has here.
- **Only its description in the document.** It stays on, with the description that is stored here.

## Ways to sign in

| Way | For |
|---|---|
| Token in a header | API keys and access tokens, such as `Authorization: Bearer …` or `X-Api-Key: …` |
| User name and password | HTTP Basic |
| OAuth | A server gives out tokens for a client ID and a client secret (*client credentials*). Gatehouse gets one, keeps it, and gets a new one before it ends |
| Certificate | Gatehouse shows a client certificate. The address has to begin with `https://` |
| No sign-in | APIs that let everybody in who reaches them |

An MCP server can have one more: a person [signs in with a browser](mcp-servers.md#a-server-where-a-person-signs-in-with-a-browser). An API cannot.

Gatehouse asks for the credential again whenever you change the address, the networks, the certificates or the way to sign in. Otherwise somebody
who does not know it could have it sent to a place of their own.

To replace a credential, for example because it has leaked, open the connector and follow *Change the sign-in or replace the credential*. The new
one counts for the next call.

## Which addresses it reaches

Without further settings, a connector reaches public addresses only. For an API in your own network, two people have a say:

- Whoever runs Gatehouse opens networks for connectors and repositories with [`egress.private_networks`](configuration.md). None is open at first, so
  the right to manage the tools of a project does not lead to the services next to Gatehouse. Leave out the networks of its database and of its
  other roles, and those where a cloud answers with credentials.
- The connector names the network that it needs, as small as possible: `192.0.2.10/32` is one machine. It has to lie in one that is open.

This is checked for the address that is really used, at every connection, so a name that suddenly means something else does not help an attacker.
When a network is closed again, the tools of the connectors that name it are gone after the next start.

Gatehouse follows no redirect of an API, because it could lead anywhere. `http://` without TLS works only for addresses in a network that the
connector names.

If the API has a certificate of your own authority, paste the certificate of that authority under *Certificates of the API*.

When [`egress.proxy`](configuration.md) is set, all requests go through the proxy, and it is the proxy that finds the address of a name. Then the
proxy has to decide what may be reached, too.

## Limits

| What | Limit |
|---|---|
| Time for a call | 15 seconds, at most 2 minutes, together with repetitions |
| Request and answer | 1 MiB each, at most 16 MiB. A compressed answer counts as large as it is when unpacked |
| Kind of answer | JSON and text. Pictures, PDF files and other binary content are refused |
| Calls at the same time | 64 to one API from each gateway |
| Answers at the same time | About 64 MiB in one gateway, and a quarter of that for one connector. When there is no room for one more, the app hears so. A call that only reads can simply be made again |
| Operations | 2,000 in a connector. At most 200 are taken or switched at once |
| Document | 4 MiB, and complete: Gatehouse fetches nothing that a document points to |
| Imported documents | The last 10 of a connector, for a day. The operations that you took stay |
| Credential | At least 8 characters. Gatehouse could not tell a shorter one from ordinary text in an answer |

**Repeating.** When the connection breaks, Gatehouse sends a request that only reads up to three times. One that changes something is sent once, and
the app hears that nobody knows whether it was done.

**Pauses.** After 5 failures in a row, Gatehouse leaves the API alone for 10 seconds and answers calls at once with an error. Then one call finds
out whether the API is back. If not, the next pause is twice as long, up to 2 minutes. A failure is no connection, a connection that breaks, or 502,
503 and 504 from something in front of the API. An answer such as "not found" is none, and neither is an operation that takes too long or answers
with 500: that can be about this one operation, and the others go on. The page of the connector shows this state, as the gateway sees it that made
the page. A test that reaches the API ends the pause there.

## What a connector is not for

- **APIs that have to know the person.** All calls use one account. If the API itself has to decide what Alice may see, a connector is the wrong
  way.
- **Files, streams and WebSockets.** For files there are workspaces.
- **Forms and uploads.** An operation whose request is no JSON, no text and no simple form cannot be a tool, and the import says so.
- **Systems that have an MCP server already.** Attach [the server](mcp-servers.md): its tools were made for models.
- **Several requests that belong together,** such as "find the customer, then their open invoices, and add them up". An app can call one tool after
  the other. If that happens often, stored code does it better.

## Switching off and deleting

*Switch off* on the page of the connector takes all its tools away at once, for everybody, and keeps everything else. That is the right button when
something looks wrong.

*Delete connector* removes its operations and its credential for good. Roles are not changed. A new connector with the same short name gives its
tools the same names, so **old roles count for them again**. Look through the roles first, or take another short name.

## When it does not work

Start with *Test* at the top of the page of the connector.

| What you see | What to do |
|---|---|
| "is not among the networks that the operator of this Gatehouse has opened" | See [above](#which-addresses-it-reaches). Ask whoever runs Gatehouse to open the network of the API |
| "has an address that Gatehouse must not connect to" | The API is in a private network. Name it in the connector. Look closely when you do not expect that: the name may lead somewhere else |
| "No address can be found for the name of the host" | Look for a mistake in the address. Ask whether the machine of Gatehouse can resolve internal names |
| "a certificate from an authority that Gatehouse does not know" | Add the certificate of your authority to the connector |
| "a certificate for another name" | Use the name that is in the certificate |
| "does not accept the credential" | It is wrong, has expired, or needs another word before it than `Bearer` |
| "sends the visitor to another address" | Often `http://` instead of `https://`, or an old host name. If operations work, it does not matter |
| "does not answer" | Wrong port, or a firewall between Gatehouse and the API |
| The test is fine, and every call is "not found" | The address and the path are put together. If the document has `/v1/tickets`, the address must not end with `/v1` |
| "This installation cannot read documents" | The role executor is missing, see [above](#what-you-need) |
| An operation is missing after the import | Look at the end of the list under the operations that cannot be tools. It says why |
| The app does not see the tool | The operation is off, a role is missing on one side, or the token has no scope `api:call`. The *Simulator* says which |
| "Calls are paused" | The API could not be reached several times. Test it when it is back, or wait |
| "the value for {id} in the path has a slash" | The API takes values such as `group/project`? Then allow the slash for this argument: *Edit*, *Arguments that may have a slash* |
| "is the limit of this connector" | Let the app ask for less, for example a smaller page. Or keep fewer fields, or raise the limit |
| The answer has `[secret]` in it | The API has repeated the credential, and Gatehouse has taken it out |

Every call is in the audit log, also a refused one. The metrics `gatehouse_connector_requests_total`, `gatehouse_connector_request_seconds` and
`gatehouse_connector_paused` show how each API is doing. `gatehouse_connector_output_mismatches_total` counts answers that did not fit the document:
the call still works, but the document is not up to date.

For an MCP server where a person has signed in with a browser there are two more. `gatehouse_connector_sign_in_ended` is 1 when somebody has to sign in again, which is also an
[alert](runbooks.md#gatehouseconnectorsignedout). `gatehouse_connector_token_refreshes_total` counts the renewals of the access by `connector` and `result`: `ok`, `refused` or `failed`.
