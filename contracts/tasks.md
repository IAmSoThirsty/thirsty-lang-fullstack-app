# Task Desk contracts

## Requests

The server binds exclusively to numeric IPv4 loopback. Use the displayed
`http://127.0.0.1:<port>` origin, not a proxy alias. Tasks have title (1–96
plain characters), description (0–500), and state `pending`,
`in-progress` or `done`. Revision starts at one and changes on edits and
uploads. Attachments are plain UTF-8 text (1–32 KiB), at most four files per
task, with ASCII names matching `[A-Za-z0-9][A-Za-z0-9_-]{0,47}.txt`.
Payloads are bounded JSON; duplicate keys are refused. A task payload cannot
name a host path or command.

| Method and path | Input / response |
| --- | --- |
| POST /api/login | user and password; sets expiring opaque cookie and returns CSRF token on success |
| GET /api/me | signed-in role, username and current CSRF token |
| POST /api/logout | empty JSON object and CSRF; revokes cookie and backing session |
| GET /api/tasks | tasks visible to the current account and event cursor |
| POST /api/tasks | title, description, state; creates owned task |
| POST /api/tasks/TASK | title, description, state, rev; updates task |
| POST /api/tasks/TASK/delete | rev; removes task and its attachments |
| POST /api/tasks/TASK/attachments | rev, name, text; stores attachment |
| GET /api/tasks/TASK/attachments/FILE | authorized text download |
| GET /api/events?since=SEQ | short-lived Server-Sent Events, resumes via Last-Event-ID |
| GET /api/admin | administrator counts and last 32 local notifications |

All mutations require an exact Origin. Mutations after login also require
X-CSRF-Token. No external CORS configuration or credentials are accepted.
Sessions use random opaque cookies, HttpOnly and SameSite=Strict, with
15-minute expiration. Plain loopback HTTP is not a production TLS session.
Passwords are bcrypt-hashed; logins are limited to 30 allowed attempts per
60 seconds in the server process. The task owner and role are rechecked at
the storage boundary.

## Effects

The runtime sees bounded decision facts rather than passwords or attachment
content. The handler checks structural input, then runs the native guest
under TARL. SQLite rechecks the same live session and task snapshot in the
final transaction; a stale revision or revoked session cannot produce an
effect. Each transaction records the task change, typed event, local
notification and HAP-1 audit receipt together, or rolls all of them back.
The receipt hashes the content-bearing input without publishing it.
`tl-tasks registration` prints the available HAP-1 declarations.

Events are local and durable. A browser reconnects to a bounded 3-second
event stream (up to four concurrent subscribers) and refreshes its authorized
snapshot on a change. Each stream poll rechecks session validity and filters
out other owners' events. This is SSE, not WebSocket protocol compatibility.
There are at most 256 task rows and 128 stored sessions; 2048 recent events,
notifications and mutation receipts are retained. No external email service
receives the local notification rows.

`backup` uses a consistent SQLite copy with integrity checking, and
`restore` copies into a new file. Both remove sessions from the destination
and preserve the source. Copies contain account hashes and task data, so
they are private operator artifacts. Copy operations are not HTTP endpoints.

Runtime verification is limited to Linux loopback and real Chromium coverage
of labeled interactions, editing, upload/download and live messages. No full
WCAG audit, cloud rollout, federated login, or separate package integration
is claimed.
