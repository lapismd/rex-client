# Specification governance

Existing dependency version updates and lockfile refreshes MAY omit canonical
edits for every author on PRs and main. Complete before/after content determines
the exemption; implementation, scripts, identities and dependency scope changes
retain mapped requirements. Functional, audit, packaging and release gates remain
required. Manifests and lockfiles own current versions.

Canonical requirements live under `spec/src`. Protected implementation changes
MUST update the mapped chapter in the same Jujutsu change.

## Requirements

| ID          | Requirement                                                                                                                                                                                                                                                                                                                                    |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| RXC-GOV-001 | `spec/src` MUST remain the canonical standalone specification and MUST build with mdBook.                                                                                                                                                                                                                                                      |
| RXC-GOV-002 | Protected crate, package, and agent-guidance changes MUST update an owning canonical chapter in the same Jujutsu change.                                                                                                                                                                                                                       |
| RXC-GOV-003 | Every normative requirement ID MUST be unique and MUST have exactly one verification row with concrete evidence.                                                                                                                                                                                                                               |
| RXC-GOV-004 | Forgejo CI MUST validate the exact pull-request head or main push revision with `pnpm spec:check`, `pnpm check`, `pnpm test`, and `pnpm build` using the locked mise tools. Required checks MUST reject direct fork PRs before checkout. Forgejo main MUST require the exact PR check and disallow direct pushes, including by administrators. |
| RXC-GOV-005 | Pull requests MUST build and verify the specification book. Forgejo CI MUST deploy the verified current-main artifact to `https://lapismd.pages.retin.eu/rex-client/` and check its published source receipt.                                                                                                                                  |

## Change map

| Protected area                                                                                                                                                                     | Required chapter               |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| `crates/rex-client/src/control.rs`, `protocol.rs`, `methods.rs`, `ordered.rs`, `error.rs`, `server.rs`                                                                             | `control.md`                   |
| `crates/rex-server-admin/src/**`                                                                                                                                                   | `control.md` and `security.md` |
| `crates/rex-client/src/handshake.rs`, `snapshot.rs`, `apc.rs`, `stream.rs`                                                                                                         | `data.md`                      |
| `crates/rex-client/src/view.rs`                                                                                                                                                    | `view.md`                      |
| `crates/rex-client/src/transport.rs`, `socket_path.rs`, `testkit.rs`                                                                                                               | `transport.md`                 |
| `Cargo.toml`, `Cargo.lock`, `crates/rex-client/Cargo.toml`, `crates/rex-server-admin/Cargo.toml`, `src/lib.rs`, `package.json`, `README.md`, `NOTICE.md`, `LICENSE.md`             | `architecture.md`              |
| `spec-validator.config.mjs`, `AGENTS.md`, `pnpm-workspace.yaml`, `spec/book.toml`, `.gitignore`, `.prettierignore`, workflow files, tooling and doctor configuration, `scripts/**` | `spec-governance.md`           |

Tracked `AGENTS.md` is standing workflow: after a verified slice, commit with
Jujutsu. Do not wait for a later user request.

A change to the supported revision range is qualified with the oldest supported welcome in the fake transport and with a live session round trip covering the newly admitted method.

## Shared release tooling pin

The release-tools commands in the repository toolchain use the reviewed 0.11.6
release. Changes to the pin follow this chapter’s specification gate and the
existing protected Forgejo checks. The setup, Rust cache and supersession actions use the commit behind the same
published release tag.

Forgejo supersedes obsolete PR and main validation. A closed PR starts only
the light cancellation job. Main cancellation preserves a running Pages writer.
Pages waits for earlier publishers and admits only the exact verified source
that remains current on main.

Rust validation uses the shared `rust-cache` action from release-tools 0.11.6.
It reads and writes compiler objects in the organization's shared S3-compatible
store when the store settings are present. Without them, or when the store is
unreachable, the job uses the runner-local archive, which only `main` saves. The
store changes build time only; required checks and their results are unchanged.

## Cargo source releases

Stable `rex-client@<version>` tags identify Forgejo releases of the Rex Client and Rex Server Admin workspace crates.
The tag MUST resolve to an exact protected-main commit that passed the required
Rust and specification checks. Consumers record the resolved commit SHA in
their manifest and Cargo lockfile. Publish the client before the administration
crate in the LapisMD Cargo registry. The publisher MUST bind both crate archives
to the approved main commit, link both registry versions to this repository,
and attach the exact registry archives to the release. Full Doctor verifies
the current Cargo version and release evidence.

The dedicated Cargo workflow defaults to read-only verification. Publication
requires an explicit apply dispatch with the exact current protected main
commit, successful required CI, and Forgejo Authorized Integrations scoped
to the workflow. Retry MUST preserve any matching published version, tag,
and archive. Required CI checks the packaged source identity of both crates.

## Changesets source release workflow

Protected main previews each version proposal and automatically creates or
updates it when releasable Changesets exist and the exact main Rust check
passes. Manual dispatch is read-only by default. Applying a proposal requires
a dedicated repository-scoped version writer restricted to this workflow.
The workflow stops if a newer main revision supersedes the plan.
The version command updates the changelog, package version and Cargo
versions, and records the Cargo version in the architecture chapter. The approved version PR passes the repository’s normal Rust checks.

The version preview may use a repository-local pnpm store on hosted runners.
The store is ignored so release preparation can verify a clean source checkout.
