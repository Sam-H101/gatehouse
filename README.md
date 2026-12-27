# Gatehouse

One server that gives AI apps the tools of an organisation, and decides for every single call whether it may happen.

Apps connect over the [Model Context Protocol](https://modelcontextprotocol.io). They can then search repositories, read and write files, call internal APIs, use the tools of MCP servers that you attach, and use
tools that your own people have written. A call only runs if the person **and** the app in front of them may use the tool, and it is in the audit log before it runs.

- **People sign in with the identity provider that you have.** Apps sign in through the browser with OAuth, or with an API token when they know nothing else.
- **Rights are given by name.** What no role allows is refused, and nobody can give away more than they have. A change that takes something away works within a second, on every server.
- **A person can be asked.** Tools that change something can wait for a confirmation, or for the approval of somebody else.
- **Credentials stay inside.** An app uses the ticket system without seeing its password, and so does the model behind it.
- **Tools of your own** are written in the browser, reviewed by a second person, signed, and run in a sandbox that reaches nothing but what was allowed.
- **The audit log shows its own damage.** Every event is chained to the one before, and a copy outside of the database shows a removed end.

It is one Go program in three parts (gateway, executor, datanode) with PostgreSQL behind it, for about a thousand people. A second, small one gives an address to MCP servers that are only a command. It works with every MCP app that supports tools over Streamable HTTP.

## Try it

You need Docker and about a quarter of an hour:

```sh
docker compose -f deploy/compose/compose.yaml up -d --build --wait
```

[Getting started](docs/getting-started.md) goes on from there, up to the first call of an app and the first one that is refused. This stack is for a look around and never for production.

## Documentation

| You want to | Read |
|---|---|
| **Use it** | |
| Connect your app | [connecting-clients.md](docs/connecting-clients.md) |
| **Run it** | |
| Install it for others, back it up, watch it, upgrade it | [operations.md](docs/operations.md), the operator guide |
| Install it on Kubernetes | [kubernetes.md](docs/kubernetes.md) |
| Look up a setting | [configuration.md](docs/configuration.md) |
| Know what to do when something is wrong | [runbooks.md](docs/runbooks.md) |
| Know how much it carries | [capacity.md](docs/capacity.md) |
| **Decide who may do what** | |
| Manage people, agents, roles, apps and tokens | [administration.md](docs/administration.md) |
| Automate that | [api.md](docs/api.md) |
| **Give apps something to work with** | |
| Folders with files | [files.md](docs/files.md) |
| Git repositories | [repositories.md](docs/repositories.md) |
| Internal APIs | [connectors.md](docs/connectors.md) |
| The tools of an MCP server | [mcp-servers.md](docs/mcp-servers.md) |
| Tools that you write | [code.md](docs/code.md) |
| **Judge it, or work on it** | |
| What it defends against, and what it does not | [threat-model.md](docs/threat-model.md) |
| How it is built | [architecture.md](docs/architecture.md) |
| Build, test, release | [development.md](docs/development.md) |
| What has changed | [CHANGELOG.md](CHANGELOG.md) |
| Why it is as it is | [plan.md](plan.md) |

## What you should know before you rely on it

- **A model can be talked into misusing every right that it has,** by a text in a file, in the answer of an API or in the description of a tool that somebody else wrote. Gatehouse limits what can happen then. It does not notice the attack. Give apps few rights, and ask a
  person before something changes. The other [accepted risks](docs/threat-model.md#accepted-risks) are written down too.
- **Everything was measured and attacked on one machine.** [capacity.md](docs/capacity.md) and the last part of [kubernetes.md](docs/kubernetes.md#what-was-tried) say what that shows and what it does not. Nobody from outside has reviewed it yet.
- **Some things are up to you:** backups, the copy of the audit log, the clocks, the identity provider. The [checklists](docs/operations.md#before-going-live) name them.

## Licence

Gatehouse is under the [PolyForm Strict License 1.0.0](LICENSE.md). In short, and only the text of the licence counts:

- **You may** use it as it is for anything that is not commercial. That includes private use, and use by charities, schools and universities, public research, health and safety organisations, and the government.
- **You may not** change it, build something new from it, pass it on or sell it.
- **A company** that wants to use it for its business, and everybody who wants more than this, needs the permission of the owner first.

Parts that others made keep their own licences.

## Report a flaw in the security

Not in a public issue, please. Use *Security*, *Report a vulnerability* on the page of the repository, which only its maintainers can read.
