# Transport

The crate opens WebSockets over an injected byte stream so that it does not
depend on a particular socket type.

A host can reach a remote Rex Server through a forwarded Unix socket. The operator forwards it with
`ssh -N -o StreamLocalBindUnlink=yes -L local.sock:remote.sock user@host`, and
the client connects to `local.sock`. The crate adds no TCP, SSH, or other
network transport; SSH authenticates the hop, and file ownership guards the
local end.

A native host may also inject its own verified TLS stream for a tailnet
endpoint. The host owns route admission, certificate checks and SNI. The
client uses the supplied DNS name for the WebSocket Host header on each
connection, including resume. The byte stream must already be secure.

## Requirements

| ID          | Requirement                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RXC-TRN-001 | The core MUST open connections through a `RexTransport` trait that returns an asynchronous byte stream. The WebSocket handshake MUST request the right subprotocol and fail when the server does not agree to it. The handshake MUST use the injected transport’s DNS authority when supplied and localhost otherwise. A supplied name MUST NOT change the protocol path, port or headers.                                                                                                                                                                 |
| RXC-TRN-002 | A Unix-socket transport MUST be provided. The default socket path MUST come from `REX_SERVER` (a path or `unix://` URL) when set, else `~/Library/Application Support/rex/server.sock` on macOS, else `$XDG_RUNTIME_DIR/rex/server.sock`.                                                                                                                                                                                                                                                                                                                  |
| RXC-TRN-003 | The test kit MUST serve the fake Rex Server both in memory and on a real Unix socket, MUST script control replies and events, and MUST script data streams, drops, close codes, and resume checks. It MUST provide a Unix-socket forward that stands in for `ssh -L`: a 0600 socket that proxies bytes to another socket and can be closed, dropping every proxied connection.                                                                                                                                                                             |
| RXC-TRN-004 | Tests that need a real Rex Server MUST be ignored unless `REX_LIVE=1`, so the default lanes run without Rex installed.                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| RXC-TRN-005 | `UnixTransport` MUST accept a socket policy, checked before every connect so that a restarted forward is checked again. The default policy MUST NOT check ownership. The owner-only policy for a given uid MUST refuse with a permission error, without connecting, unless the path is a socket and not a symlink, the socket is owned by that uid with no group or other permission bits, and its directory is owned by that uid or root and is neither group- nor other-writable. The caller supplies the uid, so the crate stays free of `unsafe` code. |

The fake transport can limit the server revision in its welcome to exercise compatibility with an older server.
