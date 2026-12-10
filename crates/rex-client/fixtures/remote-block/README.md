# A block on another host

These fixtures model a session whose server reports one `host_id` and whose
layout holds a terminal block that reports a different one. IDs and host IDs
are scrubbed placeholders.

Recorded 2026-12-10 from Rex Server 1.0.1 (API revision 31): its `GET /llms.txt`,
`/api/help`, and the shape of the installed server. No second host was
available, so the remote block's view is modelled on the documented fields
rather than captured from a live server.

What the server documents and does:

- A block's `host_id` comes from the creator that made it
  (`block_creator.list[].host_id`). It says which machine and account the block
  runs as: a different value means the block doesn't see the server's files.
- `data.connect`, `GET /api/data` and the terminal write and key calls take no
  host or route. They work for any block in a session that the control
  connection attached with `session.attach` or `session.bootstrap`. A creator
  that runs in another process or on another machine is fronted by the
  session's own server, which relays the block's methods, events and stream.
- `com.superlogical.tunnel.*` blocks forward TCP ports, Unix sockets and the
  SSH agent. They play no part in a terminal's output.
- A server reached as a host (`hosts.list`, `rex -S HOST`) reports its own
  `host_id`, so its blocks match it.
- When a block has no data source for the requested `data_ref_id` or
  subprotocol, the data connection closes with 1008 `data provider
  unavailable` after the WELCOME. `StreamEnd::Unavailable` reports it.

`tests/remote_block.rs` replays these fixtures against the fake server.
