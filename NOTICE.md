# Notices

`rex-client` is an independent, unofficial client. Rex and the Rex Server are
products of Superlogical and are not part of this repository. Superlogical does
not publish the Rex Server source; the protocol behaviour implemented here
follows the API description that a Rex Server serves at `GET /llms.txt` for API
revision 18. That description is not vendored here.

Parts of the design were informed by these MIT-licensed community clients.
No code from them is copied verbatim; where an algorithm follows theirs, the
module documentation says so.

- [shuv1337/rex-rune](https://github.com/shuv1337/rex-rune), MIT License: data
  stream handshake, resume, and snapshot handling.
- [dmmulroy/rex-sdk](https://github.com/dmmulroy/rex-sdk), MIT License: control
  connection sequencing and the terminal stream APC parser.
- [FloSch62/muxus](https://github.com/FloSch62/muxus), MIT License: skipping the
  Ghostty snapshot and seeding the screen from `com.superlogical.terminal.format`.

`a10y/rexrs` publishes no license and is not used as a source.
