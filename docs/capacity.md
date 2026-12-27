# Capacity

How much Gatehouse carries, how that was measured, how large to make each part, and what gives way first. For whoever runs it for others.

**Everything here was measured on one computer.** The gateways, the executors, the datanode, the database, Valkey, the API that the tools called and the program that made
the load shared its processors, and there was no network between them. The numbers show what a call costs, how the parts compare, whether gateways scale and whether something leaks. They
do not show that an installation on several machines reaches the same: a network, a slower disk under the database, a standby that confirms every commit, an ingress and other processors all change them.
[Measure your own](#measure-your-own-installation) before you promise anything.

## In short

| Capacity target | Measured on one computer | |
|---|---|---|
| 1,000 connected apps, each with an open listen stream | 1,050, all open within 11 seconds. In an hour none was cut off | Reached |
| 300 calls a second all the time, 1,000 for one minute | Every call was answered, seven of 60,000 at the higher rate with "try again". The first thing to get slow at 1,000 were questions to repositories. The real rates were 287 and 956, because [the clock was slow](#what-was-measured-on) | 4 % short |
| The gateway adds less than 3 ms in the median and 20 ms at the 99th percentile | Under 1 ms and 10 ms for an hour at 300 calls a second, under 1 ms and 15 ms at 1,000 | Reached |
| 50 stored tools at once on two executors, each starting in under 50 ms | With 2 processors for each executor, the whole call of a small one took 44 ms at most with the final code, and 57 ms before. With one processor for both it is 87 ms | Reached with 2 processors each |
| Three gateways, each below 60 % of its processors | With 2 processors each: 11 % at 300 calls a second, 30 % at 1,000. Two gateways: 15 % and 43 % | Reached |

- **Plan 2 ms of a gateway's processor for each call**, and look first at the disk of the audit log: a day at 300 calls a second takes 24 GB.
- **Repositories are the most expensive tools.** Each question costs 30 ms of the datanode's processors, and there is one datanode.
- **More gateways carry more.** Nothing that they share was near its end at 4,000 calls a second.

## What was measured on

A desktop computer with 8 cores (16 hardware threads, AMD Ryzen 7 9800X3D), 47 GB of memory for Linux and an NVMe disk. The stack was that of `deploy/compose` with the overlay
`test/load/compose.yaml`, which gives each part processors of its own. "Processor" on this page means one hardware thread, which is what cloud providers call a vCPU. Two threads of one core do
less than two cores.

| Part | Processors | Memory limit |
|---|---|---|
| Each of three gateways | 2 (one core) | 2 GiB |
| Two executors, 25 places each | 1 for both, or 2 and 4 for each where the text says so | 2.25 GiB |
| Datanode | 2 (one core) | 2 GiB |
| PostgreSQL 18, `shared_buffers` 1 GB | 4 | |
| Valkey, the sample API, the Git server and the identity provider | 1 for all | |
| `loadgen` | 2 (one core) | 4 GiB |

The processors were not reserved: a test browser that used 1.3 processors all the time and an idle Kubernetes test cluster ran on the same ones. They make the slowest percent
slower, and the medians hardly.

**The clock of that computer was 4.4 % slow.** This was found after the measurements, with a second clock. So every rate on this page was about 4 % lower than it says, and every time about 5 % longer: 300 calls a second were
287, 1,000 were 956, and the hour had 63 minutes. No time and no share of a processor crosses its target with that. The two rates themselves were strictly not reached, and no run has made up for it.

In the database were 1,000 people and 50 robots, 200 roles, 40 groups, 20 agents, 20 projects with a workspace each, one repository, 21 connectors with 2,000 tools and a collection of stored
tools. Each of the 1,050 connected apps had an identity, a token, connections and an open listen stream of its own.

**The mix** (`test/load/capacity.yaml`) is a guess at a working day, because nobody has a real one yet: 34 % files, 5 % repositories, 18 % an API, 8 % stored tools, 10 % `whoami`, 7 % lists and search of tools, 10 %
writes with an idempotency key, and some calls that are refused, fail or need a confirmation. Calls start at a constant rate whatever became of the earlier ones, and their time counts from the moment when they
were due. A server that falls behind therefore shows long times, and does not slow the load down.

**"Added by Gatehouse"** is the metric `gatehouse_tool_call_added_seconds`: from the arrival of the request to the audited result, without the time in which the tool itself worked. The label
`waited="true"` marks calls that change something, because the audit log has to have their beginning on the disk before they may run.

## Calls

### The mix, with one, two and three gateways

1,050 apps with 1,050 open listen streams. No call was lost, and none had a wrong outcome except seven of 60,000 in the last line: questions to the one repository, which were told to try again.

| Calls a second | Gateways | Processors of each gateway | Added, median | Added, 99th percentile | `whoami`: median, 99th percentile | Memory of each gateway |
|---|---|---|---|---|---|---|
| 300 for 40 s | 1 | 28 % | under 1 ms | under 5 ms | 1.8 ms, 4.9 ms | 0.43 GB |
| | 2 | 15 % | under 1 ms | under 7.5 ms | 1.8 ms, 5.6 ms | 0.30 GB |
| 300 for 5 min | 3 | 11 % | under 1 ms | under 7.5 ms | 1.8 ms, 5.4 ms | 0.26 GB |
| 1,000 for 40 s | 1 | **68 %** | under 2 ms | under 15 ms | 1.8 ms, 17.7 ms | 0.53 GB |
| | 2 | 43 % | under 1 ms | under 20 ms | 1.8 ms, 8.4 ms | 0.33 GB |
| 1,000 for 1 min | 3 | 30 % | under 1 ms | under 15 ms | 1.8 ms, 8.3 ms | 0.27 GB |

"Added" comes from a histogram, so it says between which limits a value was, and not the value itself.

The repairs of three reviews came after these runs, so shorter ones were done again. The last one, with the final code, was nine minutes at 300 calls a second and one at 1,000, with three gateways. All of its 222,000 calls had the
right outcome, those to the repository too. Each gateway used 11 % and 29 % of its processors, and added less than 1 ms in the median and less than 5 and 7.5 ms at the 99th percentile. One gateway alone was tried again before the third
review: 68 % at 1,000 calls a second, as before.

### How long an app waits

From the moment when the call was due to the end of its answer, with three gateways. Median and 99th percentile in milliseconds:

| Call | 300 a second | 1,000 a second | Where the time goes |
|---|---|---|---|
| `whoami` | 1.8, 5.4 | 1.8, 8.3 | The gateway alone |
| `tools/list` | 2.0, 4.9 | 2.1, 12.7 | The gateway alone |
| A refused call | 1.2, 2.4 | 1.1, 4.9 | The gateway alone |
| A list from an API | 2.2, 6.6 | 2.2, 10.4 | The API of this test answers at once |
| A change through an API | 3.3, 8.9 | 3.7, 19.1 | One commit of the audit log before it |
| `files_read` | 3.0, 8.4 | 3.8, 31.9 | The datanode |
| `files_write` | 8.4, 17.7 | 13.6, 55.8 | Commits of the audit log and of the outcome, and a file that is safely on the disk |
| A small stored tool | 8.3, 24.7 | 11.5, 40.4 | A process of its own for each run |
| `repo_search` | 16.8, 35.6 | 115, 1,008 | git in a sandbox |
| `repo_read` | 28.8, 55.6 | 85.5, 232 | git in a sandbox |

At 1,000 calls a second the questions to the repository kept both processors of the datanode busy: 53 of them came each second. That is what makes their times long, and the times of files a little longer.

### Where gateways end

`test/load/gateway.yaml` leaves out repositories and stored tools, so that datanode and executors have time left when the gateways have none. Thirty seconds at each rate:

| Calls a second | One gateway | Three gateways |
|---|---|---|
| 1,000 | 68 % of its processors. All calls: median 2.3 ms, 99th percentile 16 ms | 28 %. 2.2 ms, 12 ms |
| 2,000 | **100 %**. 26 ms, 130 ms. Still no error | 51 %. 2.4 ms, 19 ms |
| 3,000 | 58 % of the calls got a 503. The others took up to 22 seconds | 69 %. 3.1 ms, 43 ms |
| 4,000 | Not tried | 84 %. 6.6 ms, 109 ms. No error |

Three gateways carry about three times as much as one. One keeps the target for the added time at 1,000 calls a second and misses it at 2,000. Three keep it at 2,000 and miss its 99th percentile at 3,000, and at 4,000 they still
answer everything. PostgreSQL and Valkey, which all gateways share, had little to do: a third and a quarter of a processor on average over this run.

A call takes 1.3 ms of a processor in a busy gateway and up to 2 ms in one that has little to do.

## Many large answers

A result can have 1 MiB (`mcp.max_output`). Such a call costs a gateway about 26 ms of a processor, twenty times as much as a small one, because the JSON is read, searched for credentials, checked and
written several times.

| One gateway with 2 processors, results of about 0.9 MB | Outcome |
|---|---|
| 60 a second for 30 seconds | All answered. 79 % of the processors. Memory 0.6 GB with 1,050 streams |
| 1,000 at the same moment, twice | 29 % answered, the last one after 3.4 s. The others were told to try again in a second. Memory at most 0.9 GB |

Three limits keep a gateway from running out of memory:

- **Bodies of requests** get 128 MiB together, and one caller an eighth.
- **Answers of APIs** that are being read get four times the largest one, and one connector a quarter.
- **Answers on their way to apps** get 512 MiB together, and one caller an eighth. An app that does not read its answers loses its connection after 30 seconds. When there is no room, a call that only reads ends with
  "try again", and one that has changed something says that it was carried out. With an idempotency key, the same call brings the result later. Answers up to 16 KiB always go through.

With a larger `mcp.max_output` or `mcp.max_body` the second and third grow to several times the largest size: give the gateways more memory together with these settings.

## Changes of rights and tools

PostgreSQL tells every gateway at once when something changed, and each of them reads the whole policy again. With 1,000 people, 500 roles and 2,000 tools that is about 35 ms of work.

| Three gateways, in runs of their own | 300 calls a second | 1,000 calls a second |
|---|---|---|
| Nothing changes | 10 % of the processors | 29 % |
| A role changes every second | 15 % | 34 % |
| The tools of a connector change every second, and streams tell the apps | 16 % | 35 % |

Constant change costs a tenth of a processor for each gateway and shows in no median. A script that changes rights one by one is no reason to worry.

## Stored code

Each run of a stored tool has a process of its own with its own fences. Alone on a free processor it takes about 2 ms from the start to the result. An app waits 5 ms for it, with everything else around it.

| 50 runs at once on two executors with 25 places and 2 processors each | Outcome |
|---|---|
| 50 small tools at the same moment, every second for a minute | 3,000 runs, none refused. An app waited 27 ms in the median, 52 ms at the 99th percentile and 57 ms at most. With the final code it was 19, 30 and 44 ms |
| 50 at once that work for two seconds each, again and again for a minute | 1,200 runs, none refused. Start, end and the way there and back took 32 ms in the median and 42 ms at most. With the final code it was 23 and 32 ms |

**One processor for both executors is too little for this:** 43 ms in the median, 73 ms at the 99th percentile and 87 ms at most. With 4 for each the times were the same as with 2: what the last of 50 waits for is the start of the processes before it. The runs were spread over four tools, because one tool gets at most 13 of the 25 places
of an executor.

A tool that behaves badly slows the others down, and does no more than that. Beside 20 runs that did nothing but use up processors, memory and processes, an honest small tool took 67 ms in the median and 190 ms at most instead of
1.6 ms and 10 ms, on 4 processors.

2,000 published tools are 21 ms of work when a gateway reads the policy again, 14 ms when one of them has a new version and 0.25 seconds when it starts. Calls that run at that moment do not notice it.

## Pages of the administration

`test/load/pages` signs in as an administrator and follows the links of the administration until it knows every kind of page: 151 addresses, among them lists, their second pages, filters and forms. It opens each of them five times,
one after the other, while nothing else runs. The database had 1,000 people, 200 roles, 2,000 tools and 3.8 million events of the audit log.

| Pages | Time in the median |
|---|---|
| Half of all pages | up to 14 ms |
| Nine of ten | up to 23 ms |
| The slowest: one role as JSON, a file of a repository | 34 ms |
| Everybody's rights in one table (`/matrix`, 1 MB) | 20 ms |
| The audit log, with every filter of its links | 13 to 18 ms |

Every list has pages of its own, so more people, roles or tools make a list longer and not slower. What grows with the size of the log are questions with a rare answer: see below.

## The audit log

300 calls a second all day are 26 million calls. In the hour below, 100 calls of the mix left 123 events, because a call that changes something has a beginning and an end in the log. Each event took 760 bytes with its indexes.
So a day would be **24 GB in the database**, and 60 GB of write-ahead log that go to the disk, to every standby and into every backup of the log.

`test/load/run.sh day` writes a day of 3 million events in the way the gateway does it, and runs the jobs of the program on it. Its events are shorter than real ones. The last column is calculated and not measured:

| | 3 million events | A day of 32 million |
|---|---|---|
| Writing, by one gateway | 36 s: 80,000 a second, where 300 to 1,000 are needed | |
| Space in the database, with its indexes | 1.7 GB: 590 bytes each | 24 GB with real events |
| `gatehouse audit verify` | 6 to 8 s | One to two minutes |
| Closing and exporting the day | 80 s, up to a minute of it for the last seal | 4 to 6 minutes |
| The exported file | 360 MB: 120 bytes each. Real events have more different texts and need more | 4 to 8 GB |
| Dropping the day | At once: it is a table of its own | At once |

So the jobs keep up easily, and **the disk is what you have to plan**: 24 GB for each day in the database, times `audit.retention`. With a shorter retention, the exported files keep the rest in a third of the space or less.

| Question about a day with 3 million events | Time |
|---|---|
| The newest events; those of a person, an agent, a tool, a request; refused calls | 1 to 5 ms |
| Each call once | 30 ms |
| Something that never happened that day | 140 to 180 ms: PostgreSQL has to look through the whole day |

The last kind grows with the day: up to about two seconds for 32 million events in memory, and longer from a disk. It ends after 10 seconds, and at most a quarter of the connections of a gateway search at once, so calls go on meanwhile. A
question with a person, an agent or a shorter time is always fast.

## One hour at the sustained rate

300 calls a second of the mix for 60 minutes, with three gateways and 1,050 listen streams: 1,080,000 calls, and every one had the outcome that was expected. Each gateway used 11 % of its processors. What they added stayed below
1 ms in the median and 10 ms at the 99th percentile.

| | At the start | After the hour | 150 seconds after the apps had left |
|---|---|---|---|
| Memory of each gateway | 267 to 322 MB | 272 to 323 MB | 197 to 237 MB |
| Goroutines of each gateway | 2,520 | 2,520 | 67 |
| Open files of each gateway | 385 | 370 | 17 to 19 |
| Memory of the datanode, of each executor | 68, 64 MB | 68, 66 MB | |
| Connections of all gateways to the database | 62 | 15 | 13 |
| Database | 2.5 GB | 3.6 GB, all of it audit log except 0.1 GB | |

- **Nothing leaked** that one hour can show. A leak of a few megabytes a day would not show: look at the memory in the dashboard after a week.
- **The audit log was complete**: `gatehouse audit verify` checked 2.2 million rows of the day in ten chains and found nothing wrong.
- **50 listen streams ended seven times each.** They belong to the apps that work without a person, whose access tokens are valid for ten minutes. A stream ends with the token that opened it, and the apps opened them again with
  new ones.
- **Dead rows** stayed below 4,000. Autovacuum needs no other settings.
- **One in a thousand of the calls that write took 0.2 to 1.7 seconds.** They wait for a commit on a disk that they shared with everything else on the computer. The checkpoints of PostgreSQL were not the reason, and the reason was not found.
  In the ten minutes of the last run it did not happen: the slowest of 33,000 writes took 73 ms.

## How large to make each part

Begin with three gateways, two executors, one datanode and the values of the chart. Look at the dashboard *Parts and capacity* after a week, and change one thing at a time.

### Gateways

- **Processors.** Count the calls of your busiest minute. Plan 2 ms of a processor for each call a second with a mix like the one above, and 30 ms for each result of 1 MiB. The processors of a cloud provider are often slower than the
  ones here: measure one. Then plan so that the gateways that are left carry the peak when one is gone: with three, each stays below 60 %.
- **Number.** At least three, on three machines. More of them scale: with 1,000 calls a second one was at 68 % of its processors, each of two at 43 % and each of three at 30 %.
- **Memory.** 0.25 GB, 0.25 MB for each open listen stream and the budgets above. 2 GiB are right up to about 1,500 streams on one gateway. Set `GOMEMLIMIT` to about 88 % of the limit, as the
  chart and the Compose file do. Without it, the garbage collector does not know that there is an end.
- **Open files.** About one for each connected app, and 50. The limit of a container is usually far above.

### Executors

- **Places.** `executor.slots` is how many runs go on at once. Runs that wait for an API or a file hold their place meanwhile, so what counts is runs a second × seconds a run. One tool, and one caller, gets half of
  the places of each executor at most: 50 places are never all for the same tool.
- **Processors.** Plan 5 ms of a processor for each short run, most of it for its process and its fences. When many begin at once, the last one waits for all before it: with 2 processors for each of two executors, 50 at once
  were all done after about 60 ms.
- **Memory.** 256 MiB, and 80 MiB for each place.

### Datanode

There is one, so it has to be large enough. Reading and writing files costs little. **Every question to a repository starts git in a sandbox and costs about 30 ms of a processor**, so 2 processors carry about 60 a second. Give it 4 when
your agents work with code all day. A faster disk helps with large files and with updates of repositories, not with questions.

### Database

- **Processors.** 2 are enough for the sustained rate, 4 for a peak of 1,000 calls a second. Its commits matter more: every call that changes something waits for one.
- **Commit time.** Measure it with `pg_test_fsync`, or look at the metric for the wait of the audit log. With a standby that confirms each commit, the way there and back is part of it. When commits are slow, `audit.lanes` lets more of them happen at once.
- **Connections.** Each gateway opens at most `database.max_conns` and one more, the audit job up to three and each running `gatehouse` command a few. With three gateways and 20 that is about 70 of the 100 that PostgreSQL allows by default. During an upgrade
  there is one gateway more.
- **Disk.** See [the audit log](#the-audit-log). Nothing else grows with the number of calls, except the outcomes of calls with an idempotency key, which go after `limits.idempotency_ttl`: 2.5 GB for a day with 32 such calls a second.
- **Memory.** `shared_buffers` of 1 to 4 GB. Questions about the audit log read one day after the other, and the newest one should fit.

### Valkey

One processor and 256 MB are more than enough: at 1,000 calls a second it used a tenth of a processor and 10 MB. It has to be near, because every call asks it once or twice.

## Settings to change, and when

| When | Change | What to think of |
|---|---|---|
| Apps get "too many calls", and the gateways have time left | `limits.calls_per_minute`, `limits.concurrent`, or the limits of one connector | They are for each pair of person and agent. Ask first why one app needs more than ten calls a second |
| Calls wait for seconds when too many come | `limits.concurrent_total` down to about 200 for each processor of a gateway | The default of 2,000 is made for calls that wait for slow APIs. For calls that keep the processor busy it is a long line: see [what gives way first](#what-gives-way-first) |
| `gatehouse_database_wait_seconds_total` grows | `database.max_conns` up | Count the connections of all gateways together, and raise `max_connections` of PostgreSQL |
| The buffer of the audit log fills | `audit.lanes` to 4 or 8, then a faster disk for the database | More lanes are more hash chains to check. They help when commits are slow, not when the disk is full |
| "all places for stored tools are taken" | `executor.slots` with the memory for them, or one executor more (with autoscaling: `executor.autoscaling.minReplicas`, or `placesTaken`) | With less than one processor for 10 places, more places make every run slower |
| Tools for repositories are slow | More processors for the datanode, then `datanode.queries` | More queries at once on the same processors make each one slower |
| Agents need results over 1 MiB | `mcp.max_output`, with more memory for the gateways | Most models cannot use that much. A tool that asks for less is better |
| More than ten apps for one person | `mcp.streams_per_user` | Each stream takes 0.25 MB of a gateway |

## Connections

These are not settings, except where one is named. They are here because proxies, firewalls and load balancers have times of their own, and the shorter one wins.

| Connection | Values | Why |
|---|---|---|
| App to gateway | Closed after 2 minutes without a request | Longer than the 60 seconds that most load balancers allow, so that it is the load balancer who closes. The other way round, it sends a request into a connection that is just being closed, and the app sees a 502 |
| | A comment every 25 seconds on a silent listen stream | Many proxies end a connection on which nothing moves for 60 seconds. It also finds apps that are gone |
| | 30 seconds for each write, 10 seconds for headers and for the body of a request | An app that does not read must not keep its answer in memory. There is no limit for the whole answer, because a listen stream never ends |
| | HTTP/2: 250 requests at once, a ping after 30 silent seconds, 10 minutes for its answer | The answer to a ping comes behind everything that is on its way. A slow line is not a dead one |
| | HTTP/2: frames of 16 KiB in both directions | The server keeps a buffer as large as the largest frame for as long as a connection lives. With frames of 1 MiB, one large answer to each of 1,000 apps cost 1 GB until they went away |
| Gateway to PostgreSQL | At most `database.max_conns` (20), renewed after 30 to 35 minutes, looked at every 15 seconds, 5 seconds to connect | Renewing brings connections back to all servers after a failover, and the 5 minutes keep them from ending together. One more connection only listens for changes |
| Gateway to Valkey | One connection for all calls, 1 second to connect and for each write, a sign of life every 5 seconds | Without Valkey every gateway counts alone, and calls go on. So it is better to give up soon than to wait |
| Gateway to datanode and executors (gRPC) | Renewed after 90 seconds. Calls that run then have their own longest time and 30 seconds to end | A name is only asked for again when a connection ends or cannot be made, and then every 2 seconds at most. So a new executor gets work after 90 seconds at most, and a renewed certificate is used as soon |
| | A ping after 30 silent seconds, 10 seconds for its answer, also without calls | Machines and firewalls can disappear without a word |
| | 256 calls at once on a connection, 4 MiB for a message | More than all places of an executor together |
| Gateway to APIs and Git hosts | At most 100 idle connections, 8 for a host, closed after 60 seconds | Most servers close idle ones after 60 seconds or more |
| Gateway to an identity provider | As to APIs, and keys are kept in memory | Tokens are checked without asking the provider each time |

**In front of Gatehouse**, a proxy needs a time without data of more than 25 seconds for `/mcp`, no buffering of answers of the type `text/event-stream`, and connections that stay open between requests.
[operations.md](operations.md#reverse-proxy) lists what else it has to do, and [kubernetes.md](kubernetes.md#4-write-the-values) has settings for two ingress controllers.

## What gives way first

In the order in which it happened here, with the rate rising and the mix above:

1. **The processors of the datanode**, because of the questions to repositories. At about 50 a second for 2 processors, reading takes three times as long and a search seven times, while everything else goes on almost as before.
2. **The processors of the executors**, when stored tools come in bursts. The last of a burst waits for the others. When all places are taken, the app is told that nothing was done and that it can try again.
3. **The processors of the gateways.** Up to 70 % the median grows little, from 2.2 to 3.1 ms, but the slowest calls already take three to four times as long: 43 ms at the 99th percentile in place of 12. At 85 % the median is three times as long as well, and at 100 % ten times.
4. **The line in front of the tools.** At 3,000 calls a second for one gateway, 58 % of the calls got a 503 with `Retry-After`. Some of the others took 22 seconds, because 2,000 calls (`limits.concurrent_total`) shared
   2 processors. Nothing broke: the gateway needed less than 1 GB, and the first seconds after the peak were as fast as before it. With `concurrent_total` at 400, just as many calls were answered, the longest one took 2.3 seconds, and
   the gateway needed 0.3 GB less.
5. **The database** was never the first. It used about a fifth of a processor for 1,000 calls a second.

What comes long before all of these in practice is the disk of [the audit log](#the-audit-log).

## Measure your own installation

**Never on the installation that people use.** The load fills the audit log and the limits of others, and it writes files.

**Compare the clock with another one first**, for a minute, above all in a virtual machine. When it is slow, every result looks better than it is.

### The stack of this page

On a Linux machine with Docker, 16 processors and 20 GB of free memory:

```sh
test/load/run.sh start                                  # builds and starts everything, and makes people, roles and tools: 2 minutes
test/load/run.sh play capacity                          # 300 calls a second for 5 minutes, 1,000 for one
GATEWAYS=1 test/load/run.sh play gateway                # a rising rate, for the limit of one gateway. Compare 1, 2 and 3
CHANGES=policy test/load/run.sh play capacity           # with a change of rights every second, or CHANGES=tools
test/load/run.sh play large                             # results of almost 1 MiB
test/load/run.sh play starts                            # 50 stored tools at the same moment, every second. See below
test/load/run.sh play programs                          # 50 that are busy for two seconds
test/load/run.sh pages                                  # how long every kind of page of the administration takes
test/load/run.sh day 3000000                            # a day of the audit log: written, checked, exported and dropped. Needs 5 GB
test/load/run.sh play capacity -stage 300:60m           # an hour, to find leaks
test/load/run.sh stop                                   # removes everything again
```

The variables `LOAD_CPU_...` in `test/load/compose.yaml` say which processors each part gets. Give `loadgen` some of its own: it says so when it was late itself. The two executors share one processor,
which is enough for the mix and too little for 50 starts at once. For those, set `LOAD_CPU_EXECUTOR_1=4,5 LOAD_CPU_EXECUTOR_2=12,13 GATEWAYS=2` for all commands, `start` too: the executors then have the processors of the third
gateway and of the datanode. Results stay in `dist/load/results` as
text and as JSON.

### Any other installation

`cmd/loadgen` needs an address, a file with credentials and a plan:

```sh
go build -o loadgen ./cmd/loadgen
./loadgen -plan plan.yaml -apps apps.jsonl -json result.json -watch gateway-1=http://10.0.0.5:9090 # neutral:allow an address inside a cluster
```

- **The apps** are one JSON object on each line: `{"name": "person-1", "token": "ght_…"}` with an API token, or `client_id` and `client_secret` for an agent that signs in by itself. Give each one a person of its own, because limits count
  for each pair of person and agent. The tokens are as good as those of real apps: delete them afterwards.
- **`-watch`** reads the metrics of a gateway, executor or datanode, for its processors, memory and connections. The port must be reachable from where `loadgen` runs, and from nowhere else.
- **The exit code** is 0 when every target was reached, 1 when one was missed and 2 when it could not measure. So it can stand in a pipeline.

The plan, in short. `test/load/*.yaml` are examples, and `cmd/loadgen/plan.go` explains every field:

```yaml
url: https://gatehouse.example.com/mcp
streams: 1                # the share of the apps that keep a listen stream open, 0 to 1
timeout: 30s              # how long an app waits for an answer
stages:
  - {name: warm, rate: 100, for: 20s, warmup: true}   # no target is about it
  - {name: sustained, rate: 300, for: 5m}
  - {name: rush, rate: 50, for: 1m, burst: 50}        # 50 calls at the same moment, every second
calls:
  - {tool: files_read, weight: 16, args: {workspace: "files-${1-20}", path: docs/orders.md}}  # a number from 1 to 20
  - {tool: files_write, weight: 10, key: true, args: {workspace: team, path: "notes/${app}.md", content: "Note ${call}", overwrite: true}}
  - {tool: files_delete, weight: 1, apps: "person-*", expect: decision, args: {workspace: team, path: old.md}}
  - {method: tools/list, weight: 4}
targets:
  - {errors: 0.001}                                   # the share of calls with another outcome than expected
  - {stage: sustained, call: files_read, p99: 50ms}
  - {watch: "gateway*", histogram: gatehouse_tool_call_added_seconds, p50: 3ms, p99: 20ms}
  - {watch: "gateway*", cpu: 0.6}                     # the share of its processors
```

`expect` is `ok`, `failed`, `refused` or `decision` (a person has to confirm the call). `key: true` sends an idempotency key with every call.
