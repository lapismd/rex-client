# Security

A Rex Server identifies callers by transport. On the local socket, a caller has
the full rights of the account that owns the socket.

## Requirements

| ID          | Requirement                                                                                                                                                                                                                                                                                                                              |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RXC-SEC-001 | Reconnect tokens, data tickets, and stream tokens MUST NOT be printed by `Debug` or `Display`, MUST NOT implement `Serialize`, and MUST NOT appear in error messages.                                                                                                                                                                    |
| RXC-SEC-002 | The crate MUST NOT open listeners, MUST NOT enable TCP or Tailscale access on the server, and MUST NOT call `server.stop`, `server.config_reload`, or `server.tailscale.*`.                                                                                                                                                              |
| RXC-SEC-003 | A Rex Server on another machine MUST be reached only through a Unix socket, such as the local end of an SSH forward. The crate MUST NOT add a TCP, SSH, or URL-scheme transport for it, and `REX_SERVER` MUST keep resolving non-Unix URLs to no socket. Reconnect tokens and data tickets MUST cross machines only inside that forward. |
