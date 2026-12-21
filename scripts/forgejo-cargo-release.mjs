import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { Forgejo } from "@lapismd/release-tools/forgejo";
import { workflowCredentials } from "../node_modules/@lapismd/release-tools/dist/ci-release.js";
import { assertMainChecks } from "../node_modules/@lapismd/release-tools/dist/release.js";

const host = "https://code.ju.ma";
const registry = host + "/api/packages/lapismd/cargo/";
const repository = "lapismd/rex-client";
const repo = `repos/${repository}`;
const names = ["rex-client", "rex-server-admin"];
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const git = (...args) => execFileSync("git", args, { encoding: "utf8" }).trim();
const apiFor = (authorization = "") =>
  new Forgejo(host + "/api/v1/", authorization);

export function archiveSource(name, version, bytes) {
  assert.ok(names.includes(name));
  assert.match(version, /^\d+\.\d+\.\d+$/);
  const { git: provenance, path_in_vcs: path } = JSON.parse(
    execFileSync(
      "tar",
      ["-xzOf", "-", `${name}-${version}/.cargo_vcs_info.json`],
      {
        input: bytes,
        encoding: "utf8",
      },
    ),
  );
  assert.match(provenance?.sha1 ?? "", /^[a-f0-9]{40}$/);
  assert.notEqual(provenance.dirty, true);
  assert.equal(path, `crates/${name}`);
  return provenance.sha1;
}

async function readArchive(url) {
  assert.equal(new URL(url).origin, host);
  const response = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(30000),
  });
  if (response.status === 404) return null;
  assert.ok(response.ok, `Forgejo archive HTTP ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}

function cohort() {
  const { version, private: coordinator } = JSON.parse(
    readFileSync("package.json", "utf8"),
  );
  assert.equal(coordinator, true);
  assert.match(version, /^\d+\.\d+\.\d+$/);
  const tag = `rex-client@${version}`;
  const encoded = encodeURIComponent(tag);
  return {
    tag,
    version,
    tagPath: `${repo}/tags/${encoded}`,
    releasePath: `${repo}/releases/tags/${encoded}`,
    crates: names.map((name) => ({
      name,
      filename: `${name}-${version}.crate`,
      packagePath: `packages/lapismd/cargo/${name}/${version}`,
      downloadUrl: `${registry}api/v1/crates/${name}/${version}/download`,
    })),
  };
}

function assetFor(release, crate) {
  return release.assets?.find((asset) => asset.name === crate.filename);
}

async function verifyCohort(api, group, main) {
  const [tag, release] = await Promise.all([
    api.request(group.tagPath),
    api.request(group.releasePath),
  ]);
  if (
    !tag ||
    !release ||
    release.draft ||
    group.crates.some((crate) => !assetFor(release, crate))
  )
    return false;
  for (const crate of group.crates) {
    const record = await api.request(crate.packagePath);
    if (!record?.repository) return false;
    assert.equal(record.version, group.version);
    assert.equal(record.repository.full_name, repository);
    const registered = await readArchive(crate.downloadUrl);
    const attached = await readArchive(
      assetFor(release, crate).browser_download_url,
    );
    assert.ok(registered && attached);
    assert.equal(sha256(registered), sha256(attached));
    assert.equal(
      archiveSource(crate.name, group.version, registered),
      tag.commit.sha,
    );
  }
  git("merge-base", "--is-ancestor", tag.commit.sha, main);
  return true;
}

const selection = (crates) => crates.flatMap(({ name }) => ["-p", name]);
function cargo(args, options = {}) {
  return execFileSync("cargo", args, { stdio: "inherit", ...options });
}

async function publish(group, commit) {
  const read = apiFor();
  if (await verifyCohort(read, group, commit)) return;
  const prior = new Map();
  for (const crate of group.crates)
    prior.set(crate.name, await readArchive(crate.downloadUrl));
  const missing = group.crates.filter((crate) => !prior.get(crate.name));
  if (missing.length) {
    cargo([
      "package",
      "--locked",
      "--registry",
      "lapismd",
      ...selection(group.crates),
    ]);
    const metadata = JSON.parse(
      cargo(["metadata", "--locked", "--no-deps", "--format-version=1"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "inherit"],
      }),
    );
    for (const crate of group.crates) {
      const archive = readFileSync(
        join(metadata.target_directory, "package", crate.filename),
      );
      if (prior.get(crate.name))
        assert.equal(sha256(archive), sha256(prior.get(crate.name)));
      prior.set(crate.name, archive);
    }
  }
  for (const crate of group.crates)
    assert.equal(
      archiveSource(crate.name, group.version, prior.get(crate.name)),
      commit,
    );
  const credential = await workflowCredentials()();
  const api = apiFor(credential.repository);
  const registryApi = apiFor(credential.packages);
  assert.equal((await api.request(repo + "/branches/main")).protected, true);
  await assertMainChecks(api, { repository, commit }, [
    "Rex Client CI / Verify Rex Client (push)",
  ]);
  const existing = await api.request(group.tagPath);
  if (existing) assert.equal(existing.commit.sha, commit);
  if (missing.length)
    cargo(
      [
        "publish",
        "--locked",
        "--no-verify",
        "--registry",
        "lapismd",
        ...selection(missing),
      ],
      {
        env: {
          ...process.env,
          CARGO_REGISTRIES_LAPISMD_TOKEN: credential.packages,
        },
      },
    );
  for (const crate of group.crates) {
    const registered = await readArchive(crate.downloadUrl);
    assert.ok(registered);
    assert.equal(sha256(registered), sha256(prior.get(crate.name)));
    const record = await registryApi.request(crate.packagePath);
    assert.equal(record?.version, group.version);
    if (!record.repository)
      await registryApi.request(
        `packages/lapismd/cargo/${crate.name}/-/link/rex-client`,
        "POST",
      );
    assert.equal(
      (await registryApi.request(crate.packagePath)).repository?.full_name,
      repository,
    );
  }
  if (!existing)
    await api.request(repo + "/tags", "POST", {
      tag_name: group.tag,
      target: commit,
    });
  assert.equal((await api.request(group.tagPath))?.commit.sha, commit);
  let release = await api.request(group.releasePath);
  if (!release)
    release = await api.request(repo + "/releases", "POST", {
      name: group.tag,
      tag_name: group.tag,
      target_commitish: commit,
      draft: false,
      body: [
        `Forgejo Cargo release from ${commit}.`,
        "",
        ...group.crates.map(
          (crate) =>
            `- ${crate.filename} SHA-256: ${sha256(prior.get(crate.name))}`,
        ),
      ].join("\n"),
    });
  for (const crate of group.crates) {
    if (!assetFor(release, crate))
      await api.upload(
        `${repo}/releases/${release.id}/assets`,
        crate.filename,
        prior.get(crate.name),
      );
  }
  assert.equal(await verifyCohort(read, group, commit), true);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const commit = git("rev-parse", "HEAD");
  const group = cohort();
  if (process.argv[2] === "verify") {
    assert.equal(await verifyCohort(apiFor(), group, commit), true);
    console.log(`Verified ${group.tag}: ${names.join(", ")}`);
  } else {
    assert.equal(process.argv[2], "publish");
    assert.equal(process.env.GITHUB_REPOSITORY, repository);
    assert.equal(process.env.GITHUB_EVENT_NAME, "workflow_dispatch");
    assert.equal(process.env.GITHUB_REF, "refs/heads/main");
    assert.equal(process.env.GITHUB_SHA, commit);
    assert.equal(process.env.APPROVED_COMMIT, commit);
    await publish(group, commit);
  }
}
