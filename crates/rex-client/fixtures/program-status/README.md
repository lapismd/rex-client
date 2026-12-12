# Program status and foreground process

Captured 2026-12-12 from a local Rex Server 1.0.1 (build 2275, API revision
31) by a connection that said hello with revision 18, as this crate does.
User names, host names and home directories are scrubbed; process IDs,
block IDs and timestamps are as recorded.

- `process.json`: `block.method` `process` on a shell at its prompt. On macOS a
  login shell runs under `login`, which is the terminal's `child`.
- `title.json`: `block.method` `title`.
- `program-status.json`: `block.method` `program_status` while a root record
  was blocked on a permission and a nested `build/test` record was working.
  The nested record has no `app`; Rex sets its `effective_app` from the root.
- `events.jsonl`: the block events (`process_changed`,
  `program_status_changed`, `program_status_removed`, `title_changed`) that
  `rex events -s SESSION --json` printed while a script emitted OSC 7501
  reports: working, blocked on a permission with progress 40, a nested
  record, blocked on a question whose message holds literal `<b>` markup,
  a `clear` of the parent, done, and an error from a second program; then two
  `codex` reports cleared with a bare `state=clear`.

Observations the fixtures rely on:

- `process`, `program_status` and `title` and these events are available to a
  revision-18 connection.
- `session.attach_all` with `event_scope: "all"` delivers every session's
  block events without `session.attach`.
- Messages and titles arrive decoded, as plain text. Markup is not
  interpreted.
- A short-lived process (about 1.5 s) may never appear in `process_changed`.
- `done` and `error` records survive the next prompt; `clear` without an ID
  removes every record and is reported with the root ID `""`.
