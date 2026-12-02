# 0017 — Server folders

Date: 2026-12-02. Status: accepted.

On 1 December the maintainer agreed to server folders, to follow blocks and
time-limited access (ADR 0016), and on 2 December asked to start them.

## Context

A few servers fit on one page. Dozens do not. Your servers, the Servers page
and a person's page each list every server in one run, sorted by name, so the
production database, a test box and the reception desktop sit side by side.
Administrators asked for a way to keep them apart, and for a way to find one
quickly.

## Decision

### Folders arrange servers, and change nothing else

An administrator makes folders on the Servers page, such as "Production" and
"Finance". A server is in at most one folder, or in none.

A folder changes how the pages are arranged, and nothing else:

- no target, identity or network;
- no account, and nobody's access;
- nothing about sessions.

People still reach a server only through an account that lists them
(ADR 0010). Giving access to a whole folder is left for later. It would need
its own decision, because it would turn a label into a grant.

### What is kept

- **The folder list** is one record in the installation namespace (key
  `folders`), sealed like the update and backup settings. Backups already
  carry that namespace, so the backup format does not change.
- **Each folder** has an ID, a name, who set it and when.
  - A name is a label of 1 to 60 characters, the same rules as a server's
    name.
  - No two names are the same, ignoring case.
  - There are at most 64 folders.
- **A server's folder** is one field on its own record, `folder`: the folder's
  ID, or nothing.
- **The store checks it on every read and write.** A list with a bad name, a
  repeated ID or name, or more than 64 folders does not read. A server whose
  folder is not in the list does not read either. A backup's check refuses
  both.

### Changing them

Each change below:

- is an administrator's;
- needs a factor proved within ten minutes;
- counts against the servers limit;
- commits with its Activity entry in one transaction.

The changes:

- **New folder**, with a name: `server-folder-made`.
- **Rename:** `server-folder-renamed`, with the new name.
- **Delete:** `server-folder-removed`. Its servers move out of it, in the same
  transaction, and they lose nothing.
- **Removing a server** takes it out of its folder too: a removed marker keeps
  none.
- **Move a server** into a folder, or out of one: `server-moved`, with the
  folder's name, or no name when it leaves one.

A request that changes nothing writes and records nothing.

### The pages

- **The Servers page:**
  - Servers are grouped by folder, in name order, with the servers in no folder
    last, under "Other servers".
  - Each folder is a section with its name and how many servers it holds. It
    opens and closes, and each viewer's choice is remembered in their browser
    only.
  - Administrators get **New folder** beside Add server. Each folder has
    **Rename** and **Delete**, and asks before it deletes.
  - An empty folder shows, saying how a server is moved in.
- **A server's page:** "This server" gets a **Folder** card with **Change**. A
  sheet chooses a folder, or none.
- **Your servers:** a person's cards are grouped by the folders of the servers
  they reach. They see only those folders' names, and nothing of folders that
  hold none of their servers. With no folders, the page looks as it does
  today.
- **Find:** the Servers page and Your servers get a search field once there
  are more than six servers. It filters, as you type, by server, account and
  folder name, and says when nothing matches. Nothing is sent: the filtering
  happens in the page.
- **Auditors** see the folders and find servers, and change nothing.

### What a person learns

- A user sees the names of the folders that hold servers they reach, as a
  heading. They already see those servers' names.
- An auditor sees every folder, as they see every server.

## Tests

- **Changes:**
  - An administrator makes, renames and deletes folders and moves servers,
    each with a fresh factor and recorded.
  - Users and auditors are refused, and so is a stale factor.
  - Deleting a folder moves its servers out and keeps their accounts and
    sessions.
- **Bad input:**
  - names that are empty, too long or not plain;
  - a name already taken, in any case;
  - a 65th folder;
  - a move into a folder that does not exist;
  - an unknown folder or server;
  - extra fields.
- **Integrity:** a stored list or server that breaks the rules does not read,
  and stops a backup's check.
- **Folders grant nothing:** moving a server opens nothing and closes nothing.
  A user's access list shows only their own servers' folder names.
- **The pages (browser):**
  - grouping on Servers and Your servers;
  - opening and closing a folder;
  - search, with its "nothing matches";
  - New folder, Rename, Delete and the Folder card;
  - a malformed folder in an answer refused whole.
- **Sabotage:** each check is broken on purpose, both ways, and its test must
  fail on its own assertion.

## Limits

- **Older versions.** An older Keybash refuses a database whose servers have
  a folder, and the installation record of folders. Going back needs the
  database copy taken before the upgrade.
- **Folders do not grant access.** Access by folder needs a decision of its
  own.
- **One folder per server.** There are no folders inside folders.
- **Search is in the page only.** It finds what the page already holds.
