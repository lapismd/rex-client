# rex-client

[![CI](https://code.ju.ma/lapismd/rex-client/badges/workflows/ci.yml/badge.svg?branch=main)](https://code.ju.ma/lapismd/rex-client/actions?workflow=ci.yml)
[![Specification](https://img.shields.io/badge/specification-live-blue)](https://lapismd.pages.retin.eu/rex-client/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

An unofficial Rust client for the [Rex](https://www.superlogical.com/rex)
terminal multiplexer. It speaks the control protocol (`rex.control.v1`) and the
terminal data protocol (`rex.data.terminal.v1`) that a Rex Server serves on its
local socket, negotiating Rex API revisions 18 through 22.

LapisMD uses it in `terminal-host` to mirror Rex sessions, windows, and splits
into the Lapis terminal plugin.

## What it covers

- Control connection: hello and welcome, request correlation, gapless event
  sequencing, the result/event merge rule, pings, and reconnect tokens.
- Typed methods for sessions, windows, splits, ownership, blocks, data tickets,
  and terminal I/O, plus an ordered per-block writer.
- Data streams: HELLO, RESUME, WELCOME, REJECT, exact byte counting for resume,
  Ghostty snapshot skipping, and the in-band `rex1` message parser.
- Lenient decoding of `session.view`.
- A Unix-socket transport and a `testkit` fake Rex Server.

## Install from Forgejo Cargo

Configure the LapisMD Cargo registry in `.cargo/config.toml`:

```toml
[registries.lapismd]
index = "sparse+https://code.ju.ma/api/packages/lapismd/cargo/"
```

Add `rex-client = { version = "0.1", registry = "lapismd" }`. Native hosts can
also depend on `rex-server-admin` from the same registry. Each coordinated
[Forgejo release](https://code.ju.ma/lapismd/rex-client/releases) includes both
crate archives and the immutable tag that Git consumers can pin.

## Develop

```sh
mise install --locked
mise run install
pnpm spec:check
mise run check
mise run test
mise run build
mise run doctor
```

`pnpm test:live` runs the ignored live tests against a real Rex Server
(`REX_LIVE=1`).

[Specification](spec/src/index.md) · [Notices](NOTICE.md) · MIT License
