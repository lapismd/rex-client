import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { archiveSource } from "./forgejo-cargo-release.mjs";

test("both coordinated crates carry clean provenance from their own workspace path", () => {
  const root = mkdtempSync(join(tmpdir(), "rex-cargo-provenance-"));
  const version = "0.1.1";
  const commit = "f6c90004d1813a5e2ae7ac6cbb20f85dbd6c53a7";
  try {
    for (const name of ["rex-client", "rex-server-admin"]) {
      const folder = `${name}-${version}`;
      const member = join(root, folder);
      mkdirSync(member);
      const archive = (receipt) => {
        writeFileSync(
          join(member, ".cargo_vcs_info.json"),
          JSON.stringify(receipt),
        );
        return execFileSync("tar", ["-czf", "-", "-C", root, folder]);
      };
      const receipt = { git: { sha1: commit }, path_in_vcs: `crates/${name}` };
      assert.equal(archiveSource(name, version, archive(receipt)), commit);
      assert.throws(() =>
        archiveSource(name, version, archive({ ...receipt, path_in_vcs: "." })),
      );
      assert.throws(() =>
        archiveSource(
          name,
          version,
          archive({ ...receipt, git: { sha1: commit, dirty: true } }),
        ),
      );
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
