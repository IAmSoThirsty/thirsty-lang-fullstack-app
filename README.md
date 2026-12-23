# Thirsty-Lang Task Desk

A real local task manager with a browser interface, SQLite persistence, task
creation/editing/deletion, bounded text attachments, live updates, a local
notification history, and an administrator view. Thirsty-Lang 0.9.25 executes
the session/role/owner, task state, revision and upload authorization rules.
The host supplies standard bcrypt sign-in, opaque expiring sessions, HTTP,
SQLite transactions and the browser assets. This is a loopback reference, not
an Internet deployment or a claim of native browser UI.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
tl-tasks init --db tasks.db --seed fixtures/accounts.sample.json
tl-tasks serve --db tasks.db --port 8090
```

Open **http://127.0.0.1:8090**. The public fixture `editor` account uses
`local-editor-fixture-only`. The `viewer`, `other`, and `admin` alternatives
are documented in the public sample seed. These are synthetic credentials for
a disposable database. Supply different seed data for any private local use.

An editor owns their tasks; a viewer cannot mutate records. An administrator
can observe live events across users and see local notifications. A task edit
or attachment consumes the current revision, and stale edits are refused.
Attachments are plain UTF-8 text, stored in SQLite and retrieved with a download
disposition. No upload path is trusted and no external notification is sent.

```sh
tl-tasks backup --db tasks.db --copy tasks.backup.db
tl-tasks restore --db restored.db --copy tasks.backup.db
tl-tasks serve --db restored.db --port 8091
```

Copy/restore require a new destination and remove all copied sessions. The
copy still contains user password hashes and task data; keep it private.
See [API and effects](contracts/tasks.md), [feature ledger](feature-ledger.json)
and [evidence](evidence/). Separate production OAuth/JWT, PostgreSQL, published
package integrations, WebSocket parity and Docker/Kubernetes deployment are
not claimed. MIT.
