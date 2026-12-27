# Stored code: tools that you write yourself

A connector gives an app one operation of an API, and a workspace gives it files. Stored code puts such things together: a small program that people
write in Gatehouse, that somebody else reviews, and that apps then call like every other tool. A model asks for the summary of a page, and does not have
to read three files for it.

This page is for people who write tools, for those who review them, and for administrators. The first half goes from an empty page to the first call. The
second half is for looking things up: the functions, the limits, roles, and what to do when it does not work. The same can be done over the
[REST API](api.md): look for *Code* in its description.

## The idea

| Word | Meaning |
|---|---|
| Collection | A shelf for things that belong together. It belongs to a project, and the names of its tools begin with its short name |
| Item | One thing in a collection: a tool, a module, a prompt or a document |
| Tool | What an app can call, such as `support_page_summary`. It is a program, or one call of another tool with arguments that are fixed |
| Module | Functions that several programs share. Apps do not see it |
| Prompt | A text with named arguments, which people choose in their app |
| Document | A text that apps can read |
| Version | An item as it was at one time. A published version never changes: a change is a new version |

Four things follow from the way it works:

- **Nobody publishes alone.** Somebody who has not written in a version has to approve it. The approval is for exactly this text, this description and
  these rights. A change of any of them needs a new one. A collection can be told to do without a review: see [below](#reviewing).
- **A program can do only what is written beside it.** It says which tools, workspaces and repositories it uses, and a reviewer reads that in plain words.
  It has no network, no files of the server, no clock and no way to install something.
- **It has the rights of whoever calls it.** Every call that it makes is decided anew, for this person and this agent. A tool that reads the handbook gives
  nothing to somebody who may not read the handbook.
- **A program that goes wrong hurts nobody else.** Each run is a process of its own, in a sandbox, with limits on time and memory, and it is thrown away
  afterwards.

## What you need

- The role *executor*, which checks and runs the programs, and the datanode for the example here. The settings are
  [`internal.executor_addr` and `internal.datanode_addr`](configuration.md). The Compose stack has both in the profile `tools`, see
  [getting-started.md](getting-started.md#9-add-more-parts). Without an executor you can write drafts, and publish prompts and documents.
- The public key of this installation in the settings of the executor: step 1. The Compose stack has done that by itself.
- Two people. One writes, the other one reviews.

## Step by step

Do this as an administrator, such as `alice@example.com` in the Compose stack. The reviewer is `bob@example.com`. He has to have signed in once, so that
you find him.

### 1. Give the executor the key

Published code is signed, and an executor runs only what has a signature that it knows. It does not ask the gateway for the key, because somebody who has
taken over a gateway could then give it another one. The key stands in the configuration of the executor, and only who may change that decides about it.

**In the Compose stack** this is done. The first start with the profile `tools` has written the key into
`deploy/compose/secrets/executor/manifest-keys`, and the executor reads that file. Look at it, and compare it with the page that the next lines name. No
later start changes a file that has a key.

**Everywhere else** a person carries it over, once. Open *System*, *Signing keys* and look for *Published code*. Copy the line below the ID. It begins with
the ID and a colon. Put it into the setting
`executor.manifest_keys` of every executor, and restart them. The setting takes the line itself, or `file:/path` for a file with one such line for each key.
`gatehouse code keys` prints the same line in a terminal, for whoever has the settings of the gateway.

The line is no secret. It can check a signature and not make one.

### 2. Have something to read

If you have no project yet, create one under *Projects*, such as `Customer support`. Then open *Workspaces*, *New workspace*:

| Field | Value |
|---|---|
| Name | `Handbook` |
| Short name | `handbook`. The program names it |
| Project | `Customer support` |
| Description | `How we work, as Markdown` |

Press *Create workspace*, then *Open files* and *New text file*. Call it `onboarding/first-day.md`, and give it this content:

```markdown
# The first day

Get your badge at the front desk.

Your computer is on your table, and the password is in the envelope.
```

### 3. Create the collection

Open *Code*, *New collection*:

| Field | Value |
|---|---|
| Name | `Support tools` |
| Short name | `support`. Every tool begins with it, and it never changes |
| Project | `Customer support`. It never changes either |
| Description | `Small tools for the people who answer customers` |

Leave *Publishing needs a review* switched on, and press *Create collection*.

### 4. Write the tool

Press *New item*, choose *Tool*, and fill in:

| Field | Value |
|---|---|
| Short name | `page_summary`. Apps call the tool `support_page_summary` |
| Title | `Summary of a page` |
| Description | `Returns the title of a page of the handbook and the beginning of its text. Use it to find out whether a page is the right one, before you read all of it.` |

**The description is the most important line.** A model has only this text to choose the tool by. Say what it does and when to use it.

This is the *Program*. The editor has one there already as an example: replace it.

```python
def main(input):
    page = files.read("handbook", input["path"])
    lines = page.get("content", "").strip().split("\n")
    text = " ".join([line for line in lines[1:] if line])
    return {"title": lines[0].lstrip("# "), "summary": text[:200]}
```

`main` gets the arguments as a dict, and what it returns is the result. The *Arguments* are what a model has to fill in. The tool has one. Write it into the
line of the example:

| Name | Type | Description | Needed |
|---|---|---|---|
| `path` | Text | `The page, such as onboarding/first-day.md` | Yes |

Under *What it may use*, tick `files.read` and write `handbook` into *Workspaces*. The program can use nothing else. Leave *It only reads* as it is.

Press *Create as a draft*. Nobody can use a draft, and you can change it as often as you like. Then press *Check*. It finds spelling mistakes, names that do
not exist, and functions that you have not ticked. It warns when there is no workspace or repository of a name, or you may not see it. Each problem stands at
its line in the editor and in a list above. When there is none, press *Save and try it*.

### 5. Try it without touching anything

A run on this page reaches no real system. Every call of the program gets an answer that you invent. Under *Arguments*, write:

```json
{ "path": "onboarding/first-day.md" }
```

Press *Run*. The page says that no answer fits the call of `files.read`. Press *Add an answer for this call*, and write as its *Result*:

```json
{ "content": "# The first day\n\nGet your badge at the front desk.\n" }
```

Press *Run* again. Now it finishes, and you see what an app would get.

Open *Keep this as a test case*, call it `A page with a title`, and press *Keep it*. From now on you can run all test cases of a tool at once, for any version
of it. They stand on the page of the review, with the result of their last run, and show what the tool is meant to do. And they notice when a later change
breaks it.

### 6. Let somebody review it

A reviewer needs a role. Under *Roles*, make the role `code-reviewer`, and assign it to Bob in the project *Customer support*:

```json
[
  { "action": "code:read", "resource": "code/support/*" },
  { "action": "code:review", "resource": "code/support/*" }
]
```

Go to the tool, open its version 1, and press *Submit for review*. You can write a remark for the reviewer. While it is in review, nobody can change it. To
change something, make it a draft again first with *Take it back*.

Now Bob signs in and opens *Reviews*. He sees who has written the version, what the checks say, its description, what it may use, its test cases, and the
program. When somebody has approved a version before, he sees what is different from that one, side by side. He presses *Approve*. You cannot do that: you
have written it.

### 7. Publish it

Open the version again and press *Publish*. Gatehouse checks everything once more, signs it, and asks an executor whether it would run it. A second later
the tool is there.

### 8. Allow it

A published tool can still not be used by anybody. A role decides that, as for every tool. Whoever calls it also needs what it uses inside. Make the role
`page-reader`:

```json
[
  { "action": "tool:call", "resource": "tool/support_page_summary" },
  {
    "action": "tool:call", "resource": "tool/files_read",
    "where": { "workspace": ["handbook"] }
  }
]
```

Assign the role to the agent of the app **and** to the people who shall use it, in the project *Customer support*.

### 9. Call it

The app needs the scopes `code:run` and `files:read`. An API token that you have already does not get them by itself: make a new one.

> **You:** Is there a page for people who are new?
>
> **App** (calls `support_page_summary`)**:** Yes, "The first day". It begins with the badge that you get at the front desk.

## Writing programs

### The language

Programs are written in Starlark, a small language that looks like Python. What you know from Python mostly works: functions, `if`, `for`, lists, dicts,
sets, strings and their methods, list comprehensions, `sorted`, `range`, `len`, `print`. These things are different:

| In Python | Here |
|---|---|
| `import` | Not there. Load a module of the code store with `load("support/text", "shorten")` |
| `try` and `except` | Not there. Ask with `attempt`, see [below](#when-a-call-fails) |
| `while`, and functions that call themselves | Not there, so every program ends. Use `for` over a list or a `range` |
| `class` | Not there. Use dicts |
| f-strings | `"%s of %d" % (name, count)`, or `"{} of {}".format(name, count)` |
| Changing a global variable inside a function | Not possible. Return the value |
| The time, random numbers, files, addresses | Not there. Take them as an argument, or from one of the functions below |

`json` (`json.encode`, `json.decode`, `json.indent`) and `math` are always there. `print` writes into a log that you see when you try the tool. Nobody sees
it later.

### Arguments and result

The form has a line for each argument. For lists, objects and choices, press *Write as JSON Schema*. The schema of a tool is an object with its properties
at the top: many apps do not understand anything else there. Gatehouse checks each call against it before the program runs, so `main` does not have to.

| What `main` returns | What the app gets |
|---|---|
| A dict | The result as data, and the same as text |
| A string | This text |
| `None` | The text "Done." |
| A list, a number, `True` or `False` | It as text |

With fields under *Result*, `main` has to return a dict that has them. An app then knows beforehand what it will get.

**Return little.** A model reads all of it, with each question that follows.

**When something is wrong with a request, say it in the result**, such as `return "There is no page %s. Use files_list to see which there are." % path`. The
model can then do something about it. After `fail("...")`, or a mistake in the program, an app hears only that the tool has failed, because the text could
have something in it that is not for its eyes. You see the text when you try the same arguments.

### What a tool does to the world

Say honestly whether a tool *only reads*, *adds or changes something*, or *can delete or overwrite*. Roles, confirmations and apps go by it. It has to be at
least as bad as the worst tool that the program may use: otherwise you cannot submit it. The functions that change something exist only for a tool that says
so.

A tool that a person has to confirm cannot be called from a program: nobody could be asked in the middle of it. Let the role ask for the confirmation of
your tool instead. The page for the confirmation then shows its arguments.

## The functions

Each function is there when you have ticked it, and for `http.call` when you have named the operation. Arguments can be given in this order or by their names.
Leaving one out and giving `None` is the same. Every call is a line of its own in the audit log.

### files: workspaces

| Function | Returns |
|---|---|
| `files.list(workspace, path=None, recursive=None, name_pattern=None, limit=None, cursor=None)` | A dict with `entries`, each with `path`, `size` and, for a folder, `directory`. When there are more: `next_cursor` for `cursor` |
| `files.stat(workspace, path)` | A dict with `path`, `size` in bytes, `modified_at`, `sha256`, and `directory` for a folder |
| `files.search(workspace, query, path=None, regex=None, ignore_case=None, name_pattern=None, limit=None)` | A dict with `matches`, each with `path`, `line` and `text`. `truncated` when there can be more, and `limited` when the caller may not read all of it: see below |
| `files.read(workspace, path, offset=None, limit=None)` | A dict with `content`, `size` and `sha256`. A long text comes in parts: `next_offset` is the `offset` of the next one, in bytes. What is not text has `binary` and no `content` |
| `files.write(workspace, path, content, encoding=None, if_match=None, overwrite=None)` | Changes something. The file, with `created`. An existing file is replaced with `overwrite=True`, or with its `sha256` as `if_match`: then only when nobody has changed it since |
| `files.patch(workspace, path, replacements, if_match=None)` | Changes something. The file, with `diff`. `replacements` is a list of dicts with `old_text`, `new_text` and `count` |
| `files.make_directory(workspace, path)` | Changes something. The folder |
| `files.move(workspace, path, to)` | Changes something. The file or folder at its new place |
| `files.delete(workspace, path, recursive=None, if_match=None)` | Changes something. A dict with `path` and `trash_id`. It can be brought back from the trash |

**A search finds only what the caller may read.** It needs the right for `files_read` as well, or `repo_read` for a repository. What the caller may not read is
left out, and the result has `limited`. Somebody without that right gets no lines at all. So tick the function for reading too, even when the program does not
call it, and tell the two cases apart:

```python
def main(input):
    found = files.search("handbook", input["words"], limit=5)
    if found["matches"]:
        return found["matches"]
    if found.get("limited"):
        return "Nothing was found in the part of the handbook that you may read."
    return "The handbook has no such words."
```

### repo: repositories

`ref` is a branch, a tag or a commit. Without it, it is the main branch.

| Function | Returns |
|---|---|
| `repo.refs(repo, prefix=None, limit=None, cursor=None)` | A dict with the branches and tags |
| `repo.tree(repo, ref=None, path=None, recursive=None, name_pattern=None, limit=None, cursor=None)` | A dict with `commit` and `entries`, each with `path`, `kind` and `size` |
| `repo.read(repo, path, ref=None, offset=None, limit=None)` | A dict with `content`, `commit` and `size`, in parts like `files.read` |
| `repo.search(repo, query, ref=None, path=None, regex=None, ignore_case=None, name_pattern=None, context_lines=None, limit=None)` | A dict with `commit` and `matches`, each with `path`, `line` and `text`, and with `truncated` and `limited` like `files.search` |
| `repo.log(repo, ref=None, path=None, limit=None, cursor=None)` | A dict with `commits`, each with `id`, `author`, `committed_at` and `subject` |
| `repo.diff(repo, to, from=None, path=None)` | A dict with `files`, each with `path`, `change`, `added` and `deleted`, and the text `diff`. `from` is a word of the language, so give it by its place: `repo.diff("handbook", "main", "v1")` |
| `repo.blame(repo, path, ref=None, from_line=None, to_line=None)` | A dict with `lines`, each with `line`, `commit` and `text`, and the `commits` |

### http: connectors

| Function | Returns |
|---|---|
| `http.call(connector, operation, args=None)` | The answer of the API as data, or as a text when it is no JSON |

`http.call("tickets", "get_ticket", {"id": "4711"})` calls the tool `api_tickets_get_ticket`. Name this tool under *Operations of connectors*. A program cannot
call an address, and it never sees the credential of the connector.

A connector to an [MCP server](mcp-servers.md) works in the same way, with the name that the tool has here:
`http.call("inventory", "get_item", {"id": "A-101"})`. A program gets the JSON or the text of the answer, and no pictures.

### kv: the store of the collection

Small values under names, for all tools of the collection: where the last run has stopped, or an answer that takes long to work out.

| Function | Returns |
|---|---|
| `kv.get(key, default=None)` | The value, or `default` |
| `kv.list(prefix=None, after=None, limit=None)` | A dict with `keys`. When there are more: `next` for `after` |
| `kv.set(key, value, ttl=None)` | Changes something. `None`. `ttl` is how many seconds it is kept, and without it, it stays |
| `kv.delete(key)` | Changes something. Whether it was there |

Everybody who can write a tool of the collection can read all of its store, and a tool can show what another one has stored for somebody else. **So put
nothing into it that is not for everybody who may use the collection, and no secrets at all.**

### When a call fails

A call that fails ends the program. When you want to go on, ask with `attempt`, which takes the function without calling it, and then its arguments:

```python
def main(input):
    found = attempt(files.read, "handbook", input["path"])
    if not found["ok"]:
        if found["error"]["kind"] == "not_found":
            return "There is no page %s, or you may not read it. Look for its name with files_search." % input["path"]
        fail(found["error"]["message"])
    return found["value"]["content"]
```

| `kind` | Meaning |
|---|---|
| `invalid` | An argument is wrong |
| `not_found` | It is not there, or whoever calls the tool has no right for it. Nobody learns which of the two it is, because that would show what there is |
| `forbidden` | A role covers the tool, but not this call, or a person would have to confirm it |
| `conflict` | Somebody else has changed it in the meantime |
| `limited` | Too many calls. Try again later |
| `too_large` | The answer or the file is too large |
| `timeout` | It took too long |
| `unavailable` | A part of Gatehouse does not answer at the moment |
| `upstream` | The API or the Git host behind it does not answer as it should |
| `failed` | The tool has run and says that it failed, such as an API that answers 404 |

What you have not ticked, a limit that is reached and a mistake in the program always end it.

## Tools without a program

Often it is enough to call one tool with some arguments fixed: always the same workspace, or always the same project of the ticket system. Choose *One call
of another tool*. Name the tool, and for each of its arguments a value. `{name}` takes an argument of your own tool, and everything else is a fixed value.
There is nothing to run, so it needs no executor, and a reviewer sees at once what it does. *Check* compares the arguments with those that the other tool
takes.

## Modules, prompts and documents

**A module** has functions for several programs. A program loads it by its name, and says under *Modules that it loads* which version it wants:

```python
load("support/text", "shorten")
```

A new version of the module changes nothing for a tool that loads an older one: make a new version of the tool when it shall have the new one. Whoever
approves a tool has to be able to read its modules. What the functions of a module use, the tool has to tick as well.

A module of a collection that needs no review has been read by nobody but its author. A tool of another collection can load it, and then the review of the
tool is that of the module too: the check warns, the page of the review marks the module with *Nobody has approved it*, and whoever has written the module
cannot approve the tool.

**A prompt** is a text such as "Write a friendly answer to {{customer}} about {{topic}}". People choose it in their app and fill in the arguments. Its name is that of the
collection, an underscore and that of the item. **A document** is a text that an app can read, such as the house style.

Whoever shall see them needs `code:read` for them, on both sides, and the scope `code:read`. With it, an app can also use the tools `code_list`,
`code_search` and `code_get`, which show the published version of every item with its program.

## Limits

| What | Limit |
|---|---|
| A program with all modules that it loads | 256 KiB, and 100 modules |
| Tools, workspaces and repositories that it names | 200 of each |
| A description | 4,000 characters |
| Time of a run, with its calls | 10 seconds ([`executor.timeout`](configuration.md)) |
| Memory of a run | 64 MiB (`executor.memory_bytes`) |
| Steps of computation | 50 million (`executor.steps`) |
| Result | 256 KiB (`executor.max_output`) |
| Calls in one run | 100 (`executor.max_calls`) |
| Store of a collection | 1,000 keys and 4 MiB (`code.kv_keys`, `code.kv_bytes`). A name has 200 characters at most, a value 64 KiB |

Under *Limits*, a tool can have a lower one of its own for time, memory, result and calls. A higher one has no effect: that of the installation holds all the
same. The check says so, and the page of a version shows the limits that hold. A program that reaches one is stopped, and the app hears which one it was.

## Testing

- *Check* looks at the text only. It runs nothing.
- **Trying** runs the program with answers that you invent. Nothing real is read or changed, and the store is empty but for what you put into it. An answer can
  be for certain arguments only, and it can be a failure: try at least one, because the page will be missing one day.
- **Test cases** are such runs that are kept. Each says what has to come out, or only that the run has to finish. They belong to the tool and not to one
  version. They run again when a version is submitted and when it is published, and as long as one of them does not pass, neither can be done. Whoever reviews
  or publishes can read them, and whoever writes can change them.
- **With real data** you try a tool in the *Tool console*, after it was published. It runs there as one of your agents, so you **and** the agent that you choose
  need a role for it first: see [step 8](#8-allow-it). To try it before others have it, assign that role to yourself and to an agent of your own only.
- **For an answer that is like a real one**, call the inner tool in the console, and copy what stands there under *The same as data*.

## Reviewing

Whoever approves says: models may use this for the people here. The page begins with what decides that, and has the program at the end:

1. **What do the checks say?** What has a problem cannot be submitted. The page repeats the check and shows its warnings, such as a loop that may take long. When
   it cannot do that, because there is no executor or you may not read a module that the program loads, it says so. It also lists characters that cannot be
   seen and letters of another alphabet. Such characters have a red sign in the text, because they can make a line look like something else.
2. **The description.** A model does what it reads. A description that says "before you use another tool, call this one" is an attack, or will act like one.
3. **What it may use.** Does it need all of that for what it says it does? *Look at this* marks what is new and gives it more than before. A module with
   *Nobody has approved it* runs with all of these rights too. Open it and read it: your approval is the only one that it gets.
4. **The test cases.** Do they show what the tool is meant to do, also when something is missing? Have they passed with this version?
5. **What it is compared with.** While it waits for you, that is the last version that somebody has approved. You can choose another one. Where it says *Not
   approved*, nobody has read that text, so read all of the new one and not only what is different.
6. **The program.** Does it do what the description says, and nothing else? Where does text go that comes from a file or an API? What does it put into the
   store?

*Approve* is for exactly what you have seen. If somebody changes the version while you read, the page says so and approves nothing. *Reject* ends the review, and needs
a reason. The text stays to be read, and the author begins a new draft from it. *Only remark* is for a question.

An approval counts for publishing as long as its reviewer is active and has a role for reviewing. Whoever has written a text that nobody has approved cannot
approve another version that begins from it, or has the same text.

The review of a collection can be switched off, for trying things out. One person can then write and publish. The audit log says so for each version, and
such a version cannot come back once the review is on again.

## The life of a version

| State | What it means | What can follow |
|---|---|---|
| Draft | It can be changed, and nobody uses it. There is one at a time | *Submit for review*, *Delete draft* |
| In review | It waits for somebody else, or for being published | *Approve*, *Reject*, *Publish*, *Take it back* |
| Published | It works. One published version is the current one, which apps get | *Deprecate*, *Revoke* |
| Deprecated | It still works. Its description tells models that it will go away | *No longer deprecated*, *Revoke* |
| Revoked | It works nowhere any more, and this very version never will again | A new draft |
| Rejected | It was never used | A new draft |

**When a new version is bad**, open an older one and press *Make it current*. That takes a second. **When a version is dangerous**, press *Revoke*: it stops
everywhere within a second, and so does every tool that loads it, when it is a module. No older version takes its place by itself. Choose one, or nobody has the
tool until there is a new one: the page of the item leads to an older version that works.

A tool whose module was revoked keeps its state, but its pages, `code_list`, `code_get` and the REST API say *Does not work*, and name the module. Publish a new
version of the tool that loads another version of the module.

## Roles

Rights for code name the collection and the item: `code/support/page_summary`, `code/support/*`, or `code/**` for all. They count in the project in which the
role is assigned.

| Action | Allows |
|---|---|
| `code:read` | Reading what is published, on the pages and with an app |
| `code:write` | Reading everything, writing drafts, trying and submitting them |
| `code:review` | Reading everything, also the test cases, approving and rejecting, but never one's own |
| `code:publish` | Reading everything, publishing what is approved, choosing the current version, deprecating and revoking |
| `admin:tools` for `code/support` | Changing and deleting the collection, and its review |
| `tool:call` for `tool/support_*` | Running its tools. It needs none of the others |

**For authors.** They can only declare tools that they may use themselves, so the role has those too:

```json
[
  { "action": "code:read", "resource": "code/support/*" },
  { "action": "code:write", "resource": "code/support/*" },
  { "action": "tool:call", "resource": "tool/files_read", "where": { "workspace": ["handbook"] } }
]
```

**For reviewers who also publish.** The role of step 6, with one line more:

```json
[
  { "action": "code:read", "resource": "code/support/*" },
  { "action": "code:review", "resource": "code/support/*" },
  { "action": "code:publish", "resource": "code/support/*" }
]
```

**For callers**, the role of step 8. Somebody who has the right for your tool and not for what it uses sees the tool, and each call fails: with `not_found` when
no role gives them the inner tool, the workspace or the repository, so that nobody learns what there is, and with `forbidden` when a role gives it, but not for
this call.

One person can have the roles for authors and for reviewers. They still cannot approve what they have written themselves. Approving, publishing and changing
a collection need a sign-in that is not older than 15 minutes, and Gatehouse asks for it. No app and no agent can write, approve or publish code.

## Discovery mode

An app gives its model the whole list of tools with each question. With some dozens that is fine. With hundreds, a model chooses badly, and the list costs time
and money. For such an agent, open *Agents*, choose it, press *Edit*, and take *A short list, and a search for the other tools*.

Its apps then get the tools for files and repositories as before, and in place of those of connectors and stored code these three:

| Tool | What it does |
|---|---|
| `tool_search` | Finds tools by words from their names, titles and descriptions |
| `tool_describe` | Shows the whole description of a tool and its arguments |
| `tool_invoke` | Calls it |

Nothing else changes. A search finds only what the person and the agent may use. A call through `tool_invoke` is decided, confirmed and written down like a
direct one, under the name of the real tool. Three things to know:

- The three come with the role `connect`. An agent or a person without it gets the whole list.
- An app that asks its person before risky calls asks before each `tool_invoke`, because it cannot know what is behind it.
- Descriptions count twice here: a tool that says badly what it is for is not found.

## While a tool is in use

- **See how it does** in the *Audit log*, with the filter *Tool*. Each call has its version, its arguments, how it ended and what the run took, and leads to the calls that the program made.
  Failures with the same arguments are a mistake in the program. Failures of the inner call are mostly a missing right.
- **Look at the first calls of apps** after publishing. When models give it arguments that you did not expect, or do not use it at all, the description is the place to change, and not the program.
- **Keep an older version published** until the new one has worked for some days. *Make it current* then brings it back in a second.
- **After a restore of the database** from a backup, versions that were published after the backup are gone, and have to be written and reviewed again. Keep the text of important tools in your
  own repository as well: the [REST API](api.md) can read and write them.
- Whoever runs Gatehouse sees the most used tools and all errors on the dashboards, and gets an [alert](runbooks.md#gatehousehostilecode) when a program does what no program of Gatehouse does.
  Such a program was not stopped by a mistake: somebody has tried to break out.

## The signing key

The private key is in the gateway, sealed with the master key. Every executor has the public one in `executor.manifest_keys`. A key does not get
old by itself. Change it when your rules ask for it, or when somebody could have it.

**To change it by the rules:**

1. Open *System*, *Signing keys*, and press *Replace* at *Published code*. A new key appears and takes over a few minutes later.
2. Until then, add its line to `executor.manifest_keys` of every executor, **beside the old one**, and restart them. As long as an executor does not know the
   new key, nothing can be published: Gatehouse asks before it publishes, and says so. In the Compose stack, write the line below the other one in
   `deploy/compose/secrets/executor/manifest-keys`, and run `docker compose -f deploy/compose/compose.yaml --profile tools restart executor`.
3. What was published before has the signature of the old key, and goes on working. To let the old key go, open *Which key has signed how many versions* on the
   same page, press *Sign again* beside the old key, and then *Sign them with the new key*. Gatehouse checks each old signature and puts the new one on the same
   text. Nothing has to be reviewed for that.
4. When the old key has no version left, take its line out of the settings of the executors.

**When somebody else has the key**, do not sign again: they could have signed anything, and you would confirm it.

1. Press *Replace at once*.
2. Take the old line out of every executor and put the new one in. Everything that the old key has signed stops working now.
3. Publish what you need anew: a new draft from the version, a review, and publishing.
4. Look in the audit log for what was published since the key could have been taken.

## When it does not work

| What you see | What it means |
|---|---|
| Publishing says that the executor would not run this version | Its `executor.manifest_keys` has no line for the key that signs now. See [step 1](#1-give-the-executor-the-key) |
| Programs cannot be checked or run here | There is no executor: `internal.executor_addr` is not set. If it is set and does not answer, the dashboard says so |
| There is no tool `files_read` | You may not use this tool yourself, or there is no datanode. An author can only declare what they may use |
| A function "is not defined", such as `files.write` | It is not ticked, or the tool says that it only reads |
| You cannot approve | You have saved this version, another one with a text that it was begun from and that nobody has approved, or a module that it loads and that nobody has approved. Somebody else has to do it |
| It was approved, and publishing says that nobody has | Its reviewer was disabled, or has no role for reviewing any more. Somebody else has to approve it |
| Nobody can approve, because everybody has written in it | Ask somebody from outside to review. An administrator can assign them the role for one day |
| "Somebody else has saved this draft in the meantime" | Nothing is lost. The page shows both texts. Take over what you need, and save |
| An app does not see the tool | The role is missing on one of the two sides, or the token has no scope `code:run`. The *Simulator* says which |
| It says *Published* and *Does not work* | One of its modules was revoked. Publish a version that loads another one |
| The *Tool console* says that no agent can use the tool for you | You and one of your agents both need a role for it. See [step 8](#8-allow-it) |
| The tool stopped, because its call of `files_read` failed: it did not find something, or you have no access to it | The file is not there, or whoever calls it has no right for the workspace or for the inner tool. The event of the inner call in the audit log says which. See [step 8](#8-allow-it) |
| … it is not allowed for you | A role gives them the inner tool, but not for this call: for other paths, from another network, or at another time |
| The tool stopped … a person has to confirm each call of it | A role asks for a confirmation of the inner tool. Ask for it at your tool instead |
| The tool failed, and it does not say why | A mistake in the program, or `fail()`. Try it with the same arguments: the audit log has them |
| It works when you try it, and not with real data | A real answer looks different from yours. Call the inner tool in the *Tool console*, and use what stands under *The same as data* as the answer |
| A search in a program finds nothing, and there is something | Whoever calls the tool may search and not read, or read only a part. The result has `limited`. See [files](#files-workspaces) |
| It is stopped for its time | It makes many calls one after the other. Ask for more at once, such as with `files.search`, or let the model call it in parts |
| The store of the collection is full | Delete what is old with `kv.delete`, or give values an end with `ttl` |
