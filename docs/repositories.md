# Repositories: source code for apps and people

With a repository in Gatehouse, an app can look things up in your source code: find where something is done, read it, and see who changed it when and
why. It works on a copy that Gatehouse keeps up to date, the **mirror**. No app gets a credential of your Git host, and no app can change anything
there.

This page is for administrators and for people who use an app. It adds a repository step by step, shows a role, and says what to do when a sync fails.
The same can be done over the [REST API](api.md): look for *Repositories* in its description. For files that apps shall also write, there are
[workspaces](files.md).

## The idea

| Word | Meaning |
|---|---|
| Repository | The address of a Git repository, how Gatehouse signs in there, and how often it looks. It belongs to a project |
| Mirror | The copy that Gatehouse keeps, with all branches, tags and their history |
| Sync | Fetching what is new. It happens every 15 minutes, or as often as you say, and when somebody presses *Sync now* |
| Credential | A token or a key that may read the repository. It is stored encrypted, and nobody can read it on a page, also not you |

An app gets these tools, as far as its role allows them. All of them only read, and all need the scope `repo:read`:

| Tool | What it does |
|---|---|
| `repo_list` | Lists the repositories that the caller can use |
| `repo_refs` | Lists branches and tags |
| `repo_tree` | Lists files and folders, or finds files by name |
| `repo_search` | Finds lines with a text or a regular expression |
| `repo_read` | Reads a file, long ones in parts |
| `repo_log` | Lists commits, of the whole repository or of one file or folder |
| `repo_diff` | Shows what a commit has changed, or what is different between two states |
| `repo_blame` | Says for each line of a file which commit it came with |

Each works on the default branch, or on another branch, a tag or a commit that the app names.

**Whoever may read a repository may read its history.** A password that somebody took out last year is still in there. Before you add a repository,
think of what was in it, and replace credentials that ever were. Gatehouse masks what looks like a credential, but it cannot know them all.

## What you need

- A role with the action `admin:tools` in the project of the repository, or the role `administrator`.
- The role *datanode*, which keeps the mirrors. The setting is [`internal.datanode_addr`](configuration.md). The Compose stack has it in the profile
  `tools`, see [getting-started.md](getting-started.md#9-add-more-parts).
- The address of the repository, and an account or a key at the Git host **that can only read this one repository**. Many hosts call that a deploy
  token, a deploy key, or a fine-grained access token.

## Step by step, with a sample repository

The profile `tools` of the Compose stack has a small Git host for trying this out. Sign in as `alice@example.com`.

### 1. Find out the network

The sample host is in a private network of Docker, so the repository has to name this network. Ask Docker which one it is:

```sh
docker network inspect gatehouse_repositories --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}'
```

For a Git host on the internet, you do not need this.

### 2. Add the repository

If you have no project yet, create one under *Projects*, such as `Engineering`. Then open *Repositories*, *Add a repository*. First choose how Gatehouse
signs in. The sample repository is open to everybody, so take *Public, no sign-in*:

| Field | Value |
|---|---|
| Name | `Handbook` |
| Short name | `handbook`. Roles and apps use it, and it never changes |
| Project | `Engineering`. It never changes either |
| Description | `How we work: help, first week, holidays`. Models read it to choose the right repository |
| Address | `https://git:8443/public/handbook.git` |
| Private networks that it may reach | What Docker said in step 1 |

### 3. Look at the first sync

The next page says how it goes, and renews itself: *Waiting for a sync*, *Getting what is new*, *Up to date*. A large repository can take some minutes
the first time. If it fails, the page says why, see [below](#when-a-sync-fails).

Then *Open files* shows the repository as an app sees it. You can choose another branch, search, and read.

### 4. Allow it

Nobody can use the repository before a role says so. Under *Roles*, make the role `code-reader`:

```json
[
  { "action": "tool:call", "resource": "tool/repo_*", "where": { "repo": ["handbook"] } },
  { "action": "tool:call", "resource": "tool/repo_list" }
]
```

Assign it to the agent of the app **and** to the people who shall use it, in the project *Engineering*: both sides need it. The token or the sign-in
of the app needs the scope `repo:read` as well.

### 5. Try it

> **You:** What does our handbook say about the first day?
>
> **App** (calls `repo_search`, then `repo_read`)**:** `docs/first-week.md` has a list: collect your laptop, sign in to Gatehouse, meet your team.
>
> **You:** Since when is the second point there?
>
> **App** (calls `repo_blame`)**:** Since 12 January 2026. Alice Example added it with the commit "Mention Gatehouse in the first week".

## Ways to sign in at the Git host

| Way | What you enter |
|---|---|
| User name and token | An address with `https://`, a user name and an access token. As the user name, GitLab takes `oauth2`, GitHub takes `x-access-token`, others the name of the account |
| SSH key | An address with `ssh://`, a private key without a passphrase, and the key of the Git host |
| Public, no sign-in | An address with `https://`, and nothing else |

**SSH addresses** are written `ssh://git@git.example.com/team/shop.git`, with a slash behind the name of the host. The short form
`git@git.example.com:team/shop.git` means the same, and Gatehouse asks you to write it out.

**The key of the Git host** makes sure that nobody can pretend to be it. Most hosts show it in their documentation. `ssh-keyscan git.example.com`
prints it as well, but it asks over the network: compare what it says with what the host publishes.

Gatehouse asks for the credential again whenever you change the address, the networks, the certificates or the way to sign in. Otherwise somebody who
does not know it could have it sent to a place of their own. To replace one, for example because it ends soon, open *Edit* and enter the new one.

**Private networks and certificates.** Without further settings, Gatehouse reaches public addresses only. For a Git host in your own network, name the
network, as small as possible: `192.0.2.10/32` is one machine. It has to lie in a network that whoever runs Gatehouse has opened with
[`egress.private_networks`](configuration.md). None is open at first. If the host has a certificate of your own authority, paste the certificate of that
authority under *Certificates of the Git host*. Gatehouse follows no redirect to another host.

## Roles that open a part of a repository

`where` can name the repository and the path. `*` stands for any part of a name, and `**` for any number of folders:

```json
[
  { "action": "tool:call", "resource": "tool/repo_list" },
  { "action": "tool:call", "resource": "tool/repo_refs", "where": { "repo": ["shop"] } },
  { "action": "tool:call", "resource": "tool/repo_*", "where": { "repo": ["shop"], "path": ["docs/**", "web/**"] } }
]
```

What is hidden is hidden everywhere. It is not in the list of files, not in a search, and not in a difference, and `repo_log` leaves out a commit that
changed only such files. A message of a commit that changed something visible as well is shown as it is, whatever it speaks of.

Good to know when you write such a role:

- **Name folders with `/**`.** `docs/**` is the folder with everything in it. `docs/*.md` opens the files, and nobody can list the folder.
- **An app has to name a folder.** The list of the top would show the names of everything else, and a search of the whole repository would, too.
  `repo_list` tells the app which paths it may use. In the browser, the page shows these folders to begin with.
- **`repo_list` and `repo_refs` have no path**, so a rule with a path does not open them. Give them rules of their own, as above.
- **A deny for a path also refuses every call without a path**, because Gatehouse cannot know that such a call is harmless. With a deny for
  `tool/repo_*` and the path `web/internal/**`, the tools `repo_list` and `repo_refs` stop working. Rather allow only the folders that are meant. If
  you need a deny, write one for each tool that has a path.
- **Branches cannot be hidden.** Whoever may read a path may read it in every branch, tag and commit. What only some people may know needs a
  repository of its own.

## Limits

| What | Limit |
|---|---|
| Time between syncs | 15 minutes for a new repository, from 1 minute to a week. *Sync now* does it at once |
| One sync | 30 minutes. A repository has one at a time, however many gateways there are |
| Syncs at the same time | 4 on a datanode, see [`datanode.syncs`](configuration.md), and not all of them for one project while others wait. The others wait for their turn |
| Slow Git hosts | A sync gets 5 minutes, and a second more for each 32 KiB that the host sends. When that is not enough, it ends, and the next try comes later than after other failures |
| Largest mirror | 2 GiB for a new repository, up to 1 TiB. A sync that needs more is stopped, and the mirror stays as it was |
| One part of a text | 64 KiB, or up to 1 MiB when the app asks for it. The result says where the next part begins |
| Lists of files | 200 entries at a time, at most 1,000 |
| Search | 100 lines, at most 500. The result says when there are more |
| Commits | 20 at a time, at most 200 |
| Difference | 256 KiB. When it is longer, the app names a path. For somebody whose role names paths, the lines are shown for up to 100 files, and the names for up to 1,000 |
| `repo_blame` | 200 lines, at most 1,000 |
| Time for one question | 10 seconds, see [`datanode.git_timeout`](configuration.md) |

Files in Git LFS are not fetched: the tools show the small text that stands in their place, and say so. Submodules are listed and not followed: add
them as repositories of their own. Repositories with SHA-256 ids do not work.

A file whose name has a character that Gatehouse does not take, such as a backslash, a colon or a star, cannot be read. It is left out of lists and
searches, and a difference shows its name in quotes.

## When a sync fails

The page of the repository says why, in the box at the top. The mirror stays as it was, so apps go on with the last good state. After each failure
Gatehouse waits longer before it tries again: a minute, then two, then four, up to six hours. *Sync now* tries at once.

| What you see | What to do |
|---|---|
| "refused the credential" | The token is wrong, has ended, or belongs to another user name. Make a new one and enter it under *Edit* |
| "does not know the repository, or hides it" | Look for a mistake in the address. Many hosts say the same when the account has no right to read it |
| "refused the key or the user name" | The public part of the key is not registered at the Git host, or the address does not begin with `ssh://git@` |
| "did not show the host key that is registered" | The Git host has a new key, or somebody pretends to be it. Ask whoever runs it before you enter another one |
| "is in a private or special network" | Name the network in the settings. Look closely when you do not expect that: the name may lead somewhere else |
| "the certificate of the Git host is not trusted" | Add the certificate of your authority, or use the name that is in the certificate |
| "cannot be reached, or the connection broke" | Wrong port, a firewall between the datanode and the Git host, or the host is away. It is the datanode that connects, and not the gateway |
| "redirects to another address" | Often an old name of the project. Enter the address where it is now |
| "does not lead to a Git repository" | The address is that of a page. Copy the one that the Git host offers for cloning |
| "needs more than the … that its limit leaves" | Raise *Largest mirror*, if the repository may be that large |
| "an object that git refuses" | The repository has something in its history that is damaged or dangerous. Whoever looks after it can find it with `git fsck` |
| "needed too long" | The first sync of a very large repository can take more than 30 minutes over a slow line. Try again when there is less going on |

## When something else does not work

| What you see | What to do |
|---|---|
| "This installation has no place for files" | The role datanode is not set up, see [above](#what-you-need) |
| "repositories are not served here at the moment" | The datanode runs, and its git is missing or too old, or its system cannot fence git in. Its log says which. Workspaces go on working |
| "There is nothing to read yet" | The first sync has not ended. The overview says how it goes |
| "Not found, or not allowed with these arguments" | The repository, the path, the branch or the right is missing, and Gatehouse does not say which. Look at the spelling, then ask the *Simulator*. Only administrators see there which of them it is |
| The app does not see a repository | A role is missing on one side, or it names another repository |
| The app sees no tool for repositories | No role allows one, or the token has no scope `repo:read` |
| The app says something out of date | Look at when the last sync was. Then press *Sync now*, and ask again |
| A new branch is missing | The same. Only branches and tags are fetched, so a merge request is there only with its branch |
| `[masked: …]` in an answer | The file has something that looks like a credential. Take it out, and replace it where it comes from: it stays in the history |

## Deleting a repository

*Delete repository* takes it away from everybody at once. The mirror and the credential are removed, and the Git host keeps everything. Then end the
token or the key there as well. Roles are not changed. A new repository with the same short name gives **old roles their meaning back**: look through
them first, or take another short name.

The mirrors need no backup. When they are lost, the next syncs fetch them again.
