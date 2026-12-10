# Rex Client Specification

`rex-client` is a Rust client for the Rex terminal multiplexer. It speaks the
control protocol (`rex.control.v1`) and the terminal data protocol
(`rex.data.terminal.v1`) that a Rex Server exposes on its local socket.

The crate is protocol only. It owns framing, request correlation, event
sequencing, the data stream handshake, resume, Ghostty snapshot skipping, the
in-band Rex message parser, and lenient decoding of session views. It does not
own terminal rendering, Lapis session lifecycle, admission policy, or any
mapping into Lapis view state. Those belong to consumers such as
`terminal-host`'s `lapis-terminal-rex` crate.

The client targets Rex API revision 18. A Rex Server translates messages for
older client revisions, so a server that is newer than revision 18 keeps
working until it drops revision 18.

Requirement IDs use the form `RXC-<AREA>-NNN`. Each ID has exactly one row in
[Verification](verification.md).
