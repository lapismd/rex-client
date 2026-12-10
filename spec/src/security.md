# Security

A Rex Server identifies callers by transport. On the local socket, a caller has
the full rights of the account that owns the socket.

## Requirements

| ID          | Requirement                                                                                                                                                                 |
| ----------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RXC-SEC-001 | Reconnect tokens, data tickets, and stream tokens MUST NOT be printed by `Debug` or `Display`, MUST NOT implement `Serialize`, and MUST NOT appear in error messages.       |
| RXC-SEC-002 | The crate MUST NOT open listeners, MUST NOT enable TCP or Tailscale access on the server, and MUST NOT call `server.stop`, `server.config_reload`, or `server.tailscale.*`. |
