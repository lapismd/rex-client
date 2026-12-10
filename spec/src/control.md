# Control connection

The control connection is one WebSocket at `GET /api/control` with the
subprotocol `rex.control.v1`. Every frame is one JSON object in a text message.

## Requirements

| ID           | Requirement                                                                                                                                                                                                                                                 |
| ------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RXC-CTRL-001 | The client MUST send exactly one uncompressed `hello` within 5 seconds of opening the socket, with `api_revision` and `api_min_revision` set to 18. It MUST refuse to send a hello of 512 bytes or more.                                                    |
| RXC-CTRL-002 | The client MUST treat the first server message as the welcome, MUST check that its `type` is `welcome` and its `protocol` is `rex.control.v1`, and MUST fail the connection otherwise. Unknown welcome fields MUST be ignored.                              |
| RXC-CTRL-003 | Requests MUST carry a connection-unique string `id`. Responses MUST be matched by `id`, in any order, and each result MUST expose the response `seq` to the caller.                                                                                         |
| RXC-CTRL-004 | A response with an `error` MUST surface its `code`, `message`, and `status`. Unknown codes MUST be preserved and classified by `status`.                                                                                                                    |
| RXC-CTRL-005 | Events MUST be delivered in order with their `seq`. A `seq` that is not one more than the previous event's MUST end the connection with a sequence-gap error instead of being delivered.                                                                    |
| RXC-CTRL-006 | The crate MUST provide the merge rule for results and events: an event whose `seq` is at most a response's `seq` is already contained in that result and MUST be skippable by the caller.                                                                   |
| RXC-CTRL-007 | Messages with an unknown `type`, and events with an unknown inner type, MUST be skipped or passed through without failing the connection. Binary frames from the server MUST fail the connection.                                                           |
| RXC-CTRL-008 | The client MUST ping the server on the server's 120-second schedule. When the connection ends, every pending request MUST fail with a closed error that carries the close code and reason, and subscribers MUST receive one closed notification.            |
| RXC-CTRL-009 | Reconnection MUST be possible by passing the latest reconnect token to a new connection. The welcome's `resumed` flag MUST be exposed so the caller can re-read state. The client MUST NOT resend requests that were in flight when the connection dropped. |
| RXC-CTRL-010 | Typed wrappers MUST exist for the session, window, split, ownership, block, data, server, and terminal methods that a layout-mirroring consumer needs. Their argument and result types MUST follow API revision 18 field names.                             |
| RXC-CTRL-011 | Terminal writes to one block MUST be serialized: a write MUST NOT be sent until the previous write to that block has its response. Queued writes MAY be coalesced. A failed write MUST be reported and MUST NOT be retried.                                 |
| RXC-CTRL-012 | Reading a terminal screen in the `vt` format MUST page through `blob_read` when the screen does not fit in one reply.                                                                                                                                       |
