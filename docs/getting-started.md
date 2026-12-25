# Getting started

This page starts a complete Gatehouse on one machine, for a look around or for development. You need Docker and nothing else.

**Never use this stack in production.** Its people share one public password, and its connections to the database and to the identity
provider are not encrypted. It listens on the loopback address only, so other machines cannot reach it.

## State of this version

| Part | State |
|---|---|
| The stack: gateway, certificates, database, limits, sign-in provider, sample Git host, sample API, telemetry | Works |
| Sign-in as a person | Works. There is a start page, and the page on which a person confirms or refuses a call |
| MCP endpoint with an API token | Works, with one tool: `whoami` |
| Creating an API token | On the command line, see step 4 |
| Web pages for access, tools, audit and settings | Planned |
| Sign-in of an MCP client through the browser (OAuth) | Planned |
| Repositories, workspaces, API connectors and stored code as tools | Planned. The executor and the datanode start and answer the gateway, and do nothing else yet: the settings `executor.*` and `datanode.*` have no effect |
| Audit log | Works. Old events leave the database only when somebody runs `gatehouse audit retention` once a day, which this stack does not. See [architecture.md](architecture.md#life-of-a-process) |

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

Then tell each program that connects to trust it. That is better than trusting it on the whole system:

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
| `bob@example.com` | `support` | No rights until somebody grants some |
| `carol@example.com` | none | No rights until somebody grants some |

## 4. Connect an MCP client

First make an API token. This command makes an agent called `my-assistant`, which may act without a person, and gives it the role
`connect`, the least that is of any use:

```sh
docker compose -f deploy/compose/compose.yaml exec gateway gatehouse token create --config /etc/gatehouse/gatehouse.yaml \
  --agent my-assistant --create-agent --headless --role connect
```

The line that begins with `ght_` is the token. It is printed once and lives 30 days unless `--expires` says otherwise. For an agent that acts
for a person, name the person. They must have signed in once (step 3):

```sh
docker compose -f deploy/compose/compose.yaml exec gateway gatehouse token create --config /etc/gatehouse/gatehouse.yaml \
  --agent alices-assistant --create-agent --role connect --user alice@example.com
```

Such a token can do only what a role of the agent **and** a role of the person allow. `--role` is for the agent only. Alice needs nothing more,
because she is an administrator. Bob and Carol have no role, so for them add `--user-role connect`, which gives the role to the person. The
command warns you when a client with the new token would see no tool, and says what is missing.

`gatehouse token create --help` lists the other options. The command writes into the database without asking who you are, so it is for a new
installation and for emergencies.

Then give the client these settings:

| Setting | Value |
|---|---|
| Address | `https://gatehouse.localhost:8443/mcp` |
| Transport | Streamable HTTP |
| Header | `Authorization: Bearer <API token>` |

A token belongs to one agent, and optionally to one person, and it always expires. The client can do what both the agent and the person may
do, and never more. Gatehouse stores only a hash, so a token is shown once, when it is made.

Many clients read a file like this one. The names differ, so look at the documentation of yours:

```json
{
  "mcpServers": {
    "gatehouse": {
      "type": "http",
      "url": "https://gatehouse.localhost:8443/mcp",
      "headers": { "Authorization": "Bearer ${GATEHOUSE_TOKEN}" }
    }
  }
}
```

Keep the token in an environment variable, as here, or in the secret store of the client. Do not write it into a file that others can read
or that goes into a repository.

To try it, let the client call the tool `whoami`. The answer names the agent, the person, the kind of credential and its end.

A client in a container does not find `gatehouse.localhost` on the loopback address. Let it join the network `gatehouse_edge`, where the
same name and the same port lead to the gateway.

## 5. Add more parts

Profiles add services. Name them before `up`, as many as you like:

```sh
docker compose -f deploy/compose/compose.yaml --profile tools --profile ha up -d --build --wait
```

With make: `make up PROFILES="tools ha"`.

| Profile | Adds |
|---|---|
| `tools` | The executor and the datanode, a Git host with sample repositories, and a sample API |
| `ha` | A second gateway on port 8444, to see what happens when one stops |
| `telemetry` | Metrics, traces and a dashboard at <http://localhost:3000> |

**Sample Git host.** Reachable from the datanode only. `https://git:8443/public/handbook.git` and `https://git:8443/public/tickets.git` are
open. `https://git:8443/private/payroll.git` needs the user `gatehouse` and the password in `secrets/git/password`. It speaks SSH too, on port
2222.

**Sample API.** A small ticket system, reachable from the gateway only: `https://mock-api:8443`, described by `/openapi.yaml`. Its token is
in `secrets/mock-api/token`.

**Telemetry.** The gateway sends traces only when it knows where to:

```sh
GATEHOUSE_OTLP=collector:4317 docker compose -f deploy/compose/compose.yaml --profile telemetry up -d --build --wait
```

Everybody may look at the dashboard. To search in traces, sign in to it as `admin` with the password in `secrets/grafana/admin-password`.

## Change the ports

Set these variables, or write them into `deploy/compose/.env`, which git ignores too:

| Variable | Default | Meaning |
|---|---|---|
| `GATEHOUSE_PORT` | `8443` | Port of the gateway. It is part of the public address, so clients need the new one |
| `GATEHOUSE_PORT_2` | `8444` | Port of the second gateway |
| `GRAFANA_PORT` | `3000` | Port of the dashboard |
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
| A client gets `401 Unauthorized` | The token is incomplete, expired or revoked. Make a new one |
| A client sees no tools | The agent, or the person it acts for, has no role that allows one, and both need one. When you make a token, `--role` gives a role to the agent and `--user-role` to the person |
| `all predefined address pools have been fully subnetted` | Docker has no room for more networks. The stack needs seven. `docker network prune` removes those that no container uses |
| The network `executor` cannot be created | Docker Engine is older than 28. This network is cut off from the host, which older versions cannot do |
| The browser warns about the certificate | See step 2. After the certificate was renewed, import the new authority |
| The sign-in page of the provider cannot be found | The name `idp.localhost` is not known. See step 3 |
