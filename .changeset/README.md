# Rex Client Changesets

Run `pnpm changeset` to record a private Rust source release. Protected main
previews the next version. A manual apply dispatch can create the version PR
through a repository-scoped Forgejo writer. After protected-main
qualification, tag the commit `rex-client@<version>`.
