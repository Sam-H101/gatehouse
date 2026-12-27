# Getting started

This page starts a complete Gatehouse on one machine, for a look around or for development, and leads through it once: sign in, make an agent, give it
a role, connect an app, find its call in the audit log, and see a call that is refused. You need Docker, a browser and about a quarter of an
hour.

**Never use this stack in production.** Its people share one public password, and its connections to the database and to the identity
provider are not encrypted. It listens on the loopback address only, so other machines cannot reach it.

## State of this version

| Part | State |
|---|---|
| The stack: gateway, certificates, database, limits, sign-in provider, sample Git host, sample API, sample MCP server, telemetry | Works |
| Web pages for people, agents, roles, connected apps, tokens, approvals, the audit log and the system | Work |
| REST API for the same | Works, see [api.md](api.md) |
| MCP endpoint, with an API token or with a sign-in in the browser (OAuth) | Works. The tool `whoami` is always there |
| Workspaces with files, and repositories, as tools | Work, see [files.md](files.md) and [repositories.md](repositories.md). They need the datanode, so the profile `tools` of [step 9](#9-add-more-parts) |
| Internal APIs as tools, and a console to try a tool in the browser | Work, see [connectors.md](connectors.md). The import of an API description needs the executor, so the profile `tools` too |
| The tools of other MCP servers, also of those that are only a command | Work, see [mcp-servers.md](mcp-servers.md). The sample server comes with the profile `tools` |
| Tools, prompts and documents that people write in Gatehouse, with a review | Work, see [code.md](code.md). Programs need the executor, so the profile `tools` too |
| Audit log | Works. The service `audit` writes finished days to the volume `audit-exports`, and removes them from the database after 90 days |

The plan behind this table is in [plan.md](../plan.md).

## 1. Start

You need Docker Engine 28 or newer with the Compose plugin 2.24 or newer, and the free ports 8443 and 5556. In the folder of the
repository:

```sh
docker compose -f deploy/compose/compose.yaml up -d --build --wait
```

The first start builds the images and takes some minutes. The command returns when every service is healthy. If `make` is installed,
`make up` does the same.

The first start also makes a password for every service, a master key and the certificates. The passwords and the key are in
`deploy/compose/secrets`, which git ignores. Keep that folder as long as you keep the data: the database cannot be opened without it.

## 2. Trust the certificate

Gatehouse serves HTTPS with a certificate from an authority that was made for your installation only. The key of that authority was
thrown away after it signed this one certificate, so nobody can use it to sign another. Copy its certificate out of the stack:

```sh
docker compose -f deploy/compose/compose.yaml cp gateway:/certs/server/ca.crt gatehouse-ca.crt
```

Then tell each app that connects to trust it. That is better than trusting it on the whole system:

| Program | How |
|---|---|
| Browser | Import the file as a certificate authority in the browser's certificate settings, or accept the warning |
| curl | `curl --cacert gatehouse-ca.crt …` |
| Programs on Node.js | Set `NODE_EXTRA_CA_CERTS=/path/to/gatehouse-ca.crt` |
| Programs on Python or Go, and most that use OpenSSL | Set `SSL_CERT_FILE=/path/to/gatehouse-ca.crt`. The program then trusts this authority only |

The certificate is valid for 13 months at most. A start shortly before its end makes a new one with a new authority: copy the file again
then. Remove the old one from the browser when you no longer need it.

## 3. Sign in

Open <https://gatehouse.localhost:8443>. Browsers know that names ending in `.localhost` mean your own machine. A program that does not
know it needs this line in the hosts file of the system:

```text
127.0.0.1 gatehouse.localhost idp.localhost
```

The sign-in provider knows three people. The password of each is `password`.

| Person | Groups | In Gatehouse |
|---|---|---|
| `alice@example.com` | `gatehouse-admins`, `engineering` | Administrator, because `deploy/compose/gatehouse.yaml` names the group |
| `bob@example.com` | `support` | He has his own account, and no tool until somebody gives him a role |
| `carol@example.com` | none | She has her own account, and no tool until somebody gives her a role |

Press *Continue with Example sign-in* and sign in as `alice@example.com`. You see the *Dashboard* and the menu for administrators at the side. Nobody has
used a tool yet, so there are no calls. Two warnings stand above them, and both are right about this stack:

| Warning | Why |
|---|---|
| *Parts of Gatehouse are not running* | The executor and the datanode start with the profile `tools` only, see [step 9](#9-add-more-parts). Without the executor no API description can be imported, and no stored program runs |
| *The connection to the database is not verified* | The database is in a network of its own on your machine, without TLS. In production, use `sslmode=verify-full` |

In the first minute, the page can also say that the calls have not been counted yet. Under *Next steps* are links to what you do now: make an agent,
give it a role, and connect an app.

## 4. Make an agent

An app, such as an AI assistant, acts as an *agent* in Gatehouse. The agent has rights of its own, and when the app works for you, it can do only what both of you may do.

1. Open *Agents*, then *New agent*. Enter the name `My assistant` and the short name `my-assistant`.
2. Under *It works*, leave *Only for a person*, and press *Create agent*.

## 5. Give it a role

The new agent can do nothing yet. On its page, press *Assign a role*, choose the role `connect`, and leave the rest: it counts everywhere and has no
end. Press *Assign the role*. It allows the tool `whoami` and nothing else.

You yourself need nothing more, because you are an administrator. Bob would need the role `connect` as well, or the app could do nothing for
him: what counts is what both sides may do.

The *Simulator* shows what you have done. Ask whether `My assistant` may use the tool `whoami` for Alice. The answer is yes, together with the two
rules that allow it: one for Alice, and one for the agent.

## 6. Connect an app

There are two ways. The first works with every app and shows what happens. The second is the one for daily use.

### With an API token

1. Open *My account*, *API tokens*, and create a token. Give it a name and leave the rest as it is: it belongs to `My assistant`, may only connect,
   and works for 90 days.
2. **Copy the token now.** It begins with `ght_`, and nobody can show it to you again. Below it are ready configurations for some apps.

Try it without an app first. This is what an app sends when it uses a tool:

```sh
GATEHOUSE_TOKEN='<API token>'
curl --cacert gatehouse-ca.crt https://gatehouse.localhost:8443/mcp \
  -H "Authorization: Bearer $GATEHOUSE_TOKEN" -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2025-11-25' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"whoami","arguments":{}}}'
```

The answer names Alice, `My assistant`, the kind of credential and when it ends.

Now give the same to your app. Most need the address, the header and nothing more:

| Setting | Value |
|---|---|
| Address | `https://gatehouse.localhost:8443/mcp` |
| Transport | Streamable HTTP |
| Header | `Authorization: Bearer <API token>` |

Start the app so that it trusts the certificate (step 2), and ask it: "Who am I in Gatehouse?"

Keep the token in an environment variable or in the secret store of the app. Do not write it into a file that others can read or that goes into a
repository.

### With a sign-in in the browser

1. Add only the address to your app, without a header. It opens a page of Gatehouse in the browser.
2. The page says that the app is not approved yet. Nothing is approved at the start. You are an administrator, so press *Review it now*. Later you
   find such apps under *Connected apps*, *Waiting for approval*.
3. Check the host that the app comes from. Enter a name that people will recognise, choose the agent `My assistant`, leave the rest, and press
   *Approve app*.
4. Start the connection again from the app. This time the page asks whether it may act for you. Press *Allow*.

For this, the gateway has to reach the web site on which the maker of the app describes it, so your machine needs access to the internet. Which
apps were tested, and what they need, is in [connecting-clients.md](connecting-clients.md). With one that cannot do this, use a token.

An app in a container does not find `gatehouse.localhost` on the loopback address. Let it join the network `gatehouse_edge`, where the
same name and the same port lead to the gateway.

## 7. Find the call in the audit log

Open *Audit log*. Near the top is the call of `whoami`, by Alice through `My assistant`, with the outcome *Done*. Open it: it has the time, the
network address, how long the call took and the number of the request. Your own work of the last minutes is there as well: the new agent, its role and
the token.

## 8. See a refusal, and find out why

1. Open *Role assignments*. In the line with `My assistant`, press *Remove*, and confirm it.
2. Send the request of step 6 again. The answer is the error `unknown tool`. Gatehouse does not tell an app that something exists which it may
   not use.
3. Look at the newest call in the *Audit log*. For you it says more: *Denied*, because "None of the agent's roles allows it." *See which roles were
   looked at* leads to the explanation. It uses the rules of now, so it also shows whether a change has helped.
4. Assign the role again, and send the request once more.

This is the way to go whenever somebody says "my assistant cannot do this". Continue with [administration.md](administration.md): how to combine
roles, when a person should confirm a call, and which agents are dangerous.

### Without the web pages

This command makes an agent, gives it the role `connect` and prints a token for it. It writes into the database without asking who you are, so it is
for scripts that set up an installation, and for emergencies:

```sh
docker compose -f deploy/compose/compose.yaml exec gateway gatehouse token create --config /etc/gatehouse/gatehouse.yaml \
  --agent nightly-report --create-agent --headless --role connect
```

`--headless` lets the agent act without a person. To make a token for somebody instead, leave it out and add `--user alice@example.com`. They must
have signed in once, and need a role themselves: `--user-role connect` gives it. The token lives 30 days unless `--expires` says otherwise. `gatehouse
token create --help` lists the other options.

## 9. Add more parts

Profiles add services. Name them before `up`, as many as you like:

```sh
docker compose -f deploy/compose/compose.yaml --profile tools --profile ha up -d --build --wait
```

With make: `make up PROFILES="tools ha"`.

| Profile | Adds |
|---|---|
| `tools` | The executor and the datanode, a Git host with sample repositories, a sample API, and a sample MCP server |
| `ha` | A second gateway on port 8444, to see what happens when one stops |
| `telemetry` | Metrics, traces, alerts and dashboards at <http://localhost:3000> |

**Second gateway.** It is the same installation: the same tokens and sessions work at <https://gatehouse.localhost:8444>. Stop the first one with
`docker compose -f deploy/compose/compose.yaml stop gateway`, and send the request of step 6 to port 8444. Only a new sign-in needs the first one, because
the provider sends people back to the public address. In production, a load balancer stands in front of both, and the machines of all gateways and of the
database need **synchronised clocks**, by NTP for example. A gateway whose clock is more than a minute behind refuses the new tokens of the others. From a
difference of one second on, a warning in its log says so: see [administration.md](administration.md#clocks).

**Give the app something to work with.** With the profile `tools`, this takes three steps, and each guide goes through them with the samples:

1. Open *Projects* and create one, such as `Customer support`. Everything that follows belongs to a project.
2. Add one of these, or all of them:

   | What | What an app can do then | Guide |
   |---|---|---|
   | A workspace | Read, search and write files in a folder that you see in the browser too | [files.md](files.md#step-by-step) |
   | A repository, from the sample Git host | Search and read source code and its history | [repositories.md](repositories.md#step-by-step-with-a-sample-repository) |
   | A connector, to the sample API | List, read and create tickets, with a credential that the app never sees | [connectors.md](connectors.md#step-by-step-with-the-sample-api) |
   | A connector, to the sample MCP server | Look at an inventory and add items, with tools that the server already has | [mcp-servers.md](mcp-servers.md#step-by-step-with-the-sample-server) |
   | A tool of your own | Whatever you put together from the others, such as the summary of a page | [Below](#a-tool-of-your-own) in five minutes, and [code.md](code.md#step-by-step) with a review by a second person |

3. Write a role that allows the tools, and assign it to `My assistant`, as in step 5. You are an administrator and need nothing more. Anybody else
   needs the role too, or the app sees nothing new for them.

*Tool console* then shows in the browser what the app would get. An app with an API token also needs the scope of the tools, such as `files:read`:
make a new token for it. An app that has signed in through the browser asks you for the scope when it needs it.

**Sample Git host.** Reachable from the datanode only. `https://git:8443/public/handbook.git` and `https://git:8443/public/tickets.git` are
open. `https://git:8443/private/payroll.git` needs the user `gatehouse` and the password in `deploy/compose/secrets/git/password`. It speaks SSH too,
on port 2222.

**Sample API.** A small ticket system, reachable only from the network of the internal systems (`gatehouse_apis`), where the gateway and your own bridges
are: `https://mock-api:8443`, described by `/openapi.yaml`. Its token is in `deploy/compose/secrets/mock-api/token`.

**Sample MCP server.** A small inventory, reachable only from the same network: `http://mock-mcp:8080/mcp`. The server itself is only a command. The program
`gatehouse-bridge` starts it in its container and gives it this address. Its token is in `deploy/compose/secrets/mock-mcp/token`.

**Telemetry.** The gateway sends traces only when it knows where to:

```sh
GATEHOUSE_OTLP=collector:4317 docker compose -f deploy/compose/compose.yaml --profile telemetry up -d --build --wait
```

Everybody may look at the three dashboards. To search in traces, or to see which alerts fire under *Alerting*, sign in as `admin` with the password in
`deploy/compose/secrets/grafana/admin-password`. What the alerts mean is in [runbooks.md](runbooks.md). Nobody is told when one fires: this stack has nothing that sends messages.

### A tool of your own

With the profile `tools`, everything for this is there. The executor runs programs, and the first start has given it the public key of this installation. It
runs only what has a signature of that key, and nothing that somebody has written into the database. The key is in
`deploy/compose/secrets/executor/manifest-keys`: compare it with the line under *System*, *Signing keys*, *Published code*. It takes five minutes to see it work:

1. Open *Code*, *New collection*. Take the name `Desk`, the short name `desk` and the project from above, and write `Small tools` as the description. Switch
   *Publishing needs a review* off, because you are alone here, and press *Create collection*.
2. Press *New item*, choose *Tool*, and take the short name `greet`, the title `Greeting` and the description
   `Greets a person by name. Use it to find out whether the tools of this installation work.` Leave the program and its argument, which are an example, and press
   *Create as a draft*. *Check* and *Save and try it* are there for programs that need more thought.
3. Go to the tool, open its version 1, and press *Submit for review*, then *Publish*.
4. Under *Roles*, make the role `greeter`, and assign it to `My assistant`:

   ```json
   [{ "action": "tool:call", "resource": "tool/desk_greet" }]
   ```

5. Open *Tool console*, choose `My assistant` and the tool `desk_greet`, write a name and press *Run the tool*. The answer says hello, and *Audit log* has the
   call with what the run took.

An app gets the tool with the next list that it asks for. Its API token needs the scope `code:run`. [code.md](code.md) goes on from here: a tool that reads a
page of a workspace, a trial that touches nothing, and a review by somebody else.

## Change the ports

Set these variables, or write them into `deploy/compose/.env`, which git ignores too:

| Variable | Default | Meaning |
|---|---|---|
| `GATEHOUSE_PORT` | `8443` | Port of the gateway. It is part of the public address, so apps need the new one |
| `GATEHOUSE_PORT_2` | `8444` | Port of the second gateway |
| `GRAFANA_PORT` | `3000` | Port of the dashboards |
| `GATEHOUSE_OTLP` | empty | Where traces go |
| `GATEHOUSE_SECRETS` | `./secrets` | Folder of the passwords and keys |

The port of the sign-in provider, 5556, cannot be changed: its address has to be the same for the browser and for the gateway.

All settings of Gatehouse itself are in [configuration.md](configuration.md). The stack uses `deploy/compose/gatehouse.yaml`.

## Stop, and start over

```sh
docker compose -f deploy/compose/compose.yaml --profile '*' down
```

This removes the containers and keeps the data. The next start goes on where you stopped.

To start over, remove the data **and** the secrets, because each is useless without the other. This cannot be undone:

```sh
docker compose -f deploy/compose/compose.yaml --profile '*' down --volumes
rm -r deploy/compose/secrets/*/
```

## When something does not work

`docker compose -f deploy/compose/compose.yaml ps -a` shows which service has a problem, and
`docker compose -f deploy/compose/compose.yaml logs <service>` says what it is.

| What you see | What it means |
|---|---|
| `port is already allocated`, `address already in use` | Another program uses the port. See "Change the ports" |
| `The database volume exists, but the passwords … are gone` | The secrets folder was removed or the repository was cloned again. Restore the folder, or start over |
| An app gets `401 Unauthorized` | The token is incomplete, has ended or was revoked. Make a new one |
| An app sees no tools | The agent, or the person it acts for, has no role that allows one, and both need one. *My account* shows the number of tools for each token. The *Simulator* says why |
| One of several gateways answers new tokens with 401 | Its clock is behind. See [administration.md](administration.md#clocks) |
| An app cannot sign in with the browser | See [connecting-clients.md](connecting-clients.md#when-it-does-not-work) |
| Gatehouse asks for a new sign-in before a change | The last one is more than 15 minutes ago. See [administration.md](administration.md#fresh-sign-in) |
| Nobody can administer Gatehouse any more | See [administration.md](administration.md#locked-out) |
| `all predefined address pools have been fully subnetted` | Docker has no room for more networks. The stack needs seven. `docker network prune` removes those that no container uses |
| The network `executor` cannot be created | Docker Engine is older than 28. This network is cut off from the host, which older versions cannot do |
| The browser warns about the certificate | See step 2. After the certificate was renewed, import the new authority |
| The sign-in page of the provider cannot be found | The name `idp.localhost` is not known. See step 3 |
