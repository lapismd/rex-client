# Rex Client agent guide

This repository owns the `rex-client` Rust crate: an unofficial client for the
Rex terminal multiplexer's control and terminal data protocols.

## Ownership

- Keep protocol framing, request and event sequencing, the data handshake,
  resume, snapshot skipping, the in-band message parser, view decoding, socket
  discovery, and the fake Rex Server test kit here.
- Keep Lapis session lifecycle, admission policy, viewer fan-out, and any
  mapping into Lapis view models in consumers such as `terminal-host`'s
  `lapis-terminal-rex` crate.
- Rex is closed source. Do not vendor Rex Server documentation. Port logic only
  from MIT-licensed clients and record them in `NOTICE.md`. Never copy code from
  projects without a license, such as `a10y/rexrs`.

## Canonical specification

Normative behavior lives under [`spec/src`](./spec/src). Apply this authority
order when sources disagree:

1. Higher-level workspace instructions and this tracked guide.
2. The owning `RXC-<AREA>-NNN` requirement and verification row in `spec/src`.
3. Public crate API.
4. Tests as verification evidence.
5. README.

Update the owning chapter before or with a protected change. Run
`pnpm spec:first` after changing protected paths.

## Protocol revision

The crate supports Rex API revisions 18 through 22. Raising the maximum means re-reading the server's
`GET /llms.txt` for the new revision, updating typed methods and the
`control.md` requirements, and re-recording live fixtures with
`pnpm test:live` against a real Rex Server.

## Workflow

1. Inspect `jj --no-pager st` and preserve unrelated changes.
2. Read the relevant specification page and requirement IDs.
3. Update the specification and verification map before implementation.
4. Add focused regression evidence, using the `testkit` fake server.
5. Run `pnpm spec:check`, `pnpm check`, `pnpm test`, and `pnpm build`.
6. Commit the verified slice with Jujutsu. This is a standing request; do not
   wait for the user to ask.
