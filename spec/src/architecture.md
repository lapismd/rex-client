# Architecture

The Cargo workspace contains the `rex-client` session and transport library and
the separate `rex-server-admin` library for verified runtime reads and native host enrollment. Package
scripts in `package.json` wrap Cargo and the
specification validator. The README links the CI status and the published
specification (RXC-GOV-004 and RXC-GOV-005).

The crate root re-exports the types most consumers need: the control and data
connections, errors, client info and reconnect tokens, terminal streams,
`RexTransport`, `UnixTransport` with its `SocketPolicy`, and `SessionView`.

The private pnpm manifest supplies documentation and validation tools. Cargo
owns compilation and testing. The deployable specification uses signed Turbo
caching, and Rust compiler artifacts use sccache.

The `server` module reads server information on a dedicated control connection.
It shares protocol framing with the session client. Its callers decide how to
admit the transport and when to refresh the status.

## Requirements

| ID          | Requirement                                                                                                                                                                                                    |
| ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RXC-PKG-001 | The crate MUST be named `rex-client`, MUST forbid `unsafe` code, and MUST be consumable by Git revision from sibling repositories without a crates.io release.                                                 |
| RXC-PKG-002 | The crate MUST depend only on Tokio, tokio-tungstenite, futures-util, serde, serde_json, base64, and thiserror at runtime. It MUST NOT depend on Lapis, terminal-host, or any rendering library.               |
| RXC-PKG-003 | `pnpm build`, `pnpm check`, and `pnpm test` MUST run Cargo build, rustfmt, Clippy with warnings denied, and the full test suite.                                                                               |
| RXC-PKG-004 | The repository MUST be MIT licensed, and `NOTICE.md` MUST credit the MIT community clients that informed the design. It MUST NOT vendor Rex Server documentation or code from projects without a license.      |
| RXC-PKG-005 | The `testkit` feature MUST provide an in-process fake Rex Server so consumers can test against the protocol without a real Rex installation. The feature MUST be off by default.                               |
| RXC-PKG-006 | Local Tailscale enrollment MUST live in the separate private, unsafe-free `rex-server-admin` crate, which MUST reuse `rex-client` control framing. The session client MUST NOT depend on the enrollment crate. |

The control connection negotiates its revision once per hello. Consumers can use the selected revision to expose versioned host actions.

Changesets governs the private Cargo version and lockfile for the
`rex-client@<version>` release series. Repository source tags identify commits
qualified by the required protected-main Rust check.

Rex Client and Rex Server Admin share the repository Changesets version.
The crates are publishable only to LapisMD’s Forgejo Cargo registry. Publish
the client first so the administration crate can resolve the same version.

Version 0.1.1 is the first registry release for both Rex crates.
