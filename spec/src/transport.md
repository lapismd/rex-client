# Transport

The crate opens WebSockets over an injected byte stream so that it does not
depend on a particular socket type.

## Requirements

| ID          | Requirement                                                                                                                                                                                                                               |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RXC-TRN-001 | The core MUST open connections through a `RexTransport` trait that returns an asynchronous byte stream. The WebSocket handshake MUST request the right subprotocol and fail when the server does not agree to it.                         |
| RXC-TRN-002 | A Unix-socket transport MUST be provided. The default socket path MUST come from `REX_SERVER` (a path or `unix://` URL) when set, else `~/Library/Application Support/rex/server.sock` on macOS, else `$XDG_RUNTIME_DIR/rex/server.sock`. |
| RXC-TRN-003 | The test kit MUST serve the fake Rex Server both in memory and on a real Unix socket, MUST script control replies and events, and MUST script data streams, drops, close codes, and resume checks.                                        |
| RXC-TRN-004 | Tests that need a real Rex Server MUST be ignored unless `REX_LIVE=1`, so the default lanes run without Rex installed.                                                                                                                    |
