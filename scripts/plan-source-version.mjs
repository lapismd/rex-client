import { spawnSync } from "node:child_process";

const repository = "lapismd/rex-client";
const server = "https://code.ju.ma";
const api = `${server}/api/v1/`;
const environment = process.env;
const apply =
  environment.GITHUB_EVENT_NAME === "workflow_dispatch" &&
  environment.APPLY_VERSION === "true";

async function request(url, bearer) {
  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${bearer}` },
    redirect: "error",
  });
  if (!response.ok)
    throw new Error(`Forgejo request failed (${response.status})`);
  return response.json();
}

if (
  environment.GITHUB_REPOSITORY !== repository ||
  environment.GITHUB_REF !== "refs/heads/main" ||
  !/^[a-f0-9]{40}$/.test(environment.GITHUB_SHA ?? "") ||
  !environment.READ_TOKEN
)
  throw new Error("Expected the protected Rex Client main workflow");

const root = `${api}repos/${repository}`;
const main = await request(`${root}/branches/main`, environment.READ_TOKEN);
if (
  main.commit.id !== environment.GITHUB_SHA ||
  !main.protected ||
  main.user_can_push
)
  throw new Error("The workflow source must be current protected main");

let token = environment.READ_TOKEN;
if (apply) {
  const checks = await request(
    `${root}/commits/${main.commit.id}/status`,
    token,
  );
  const verify = checks.statuses.find(
    (check) => check.context === "Rex Client CI / Verify Rex Client (push)",
  );
  if (verify?.status !== "success")
    throw new Error(
      "The exact main Rust check must pass before preparing a version PR",
    );
  const audience = environment.RELEASE_REPOSITORY_AUDIENCE;
  const requestUrl = environment.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = environment.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!audience || !requestUrl || !requestToken)
    throw new Error(
      "Configure the repository-scoped Forgejo version writer integration",
    );
  const url = new URL(requestUrl);
  url.searchParams.set("audience", audience);
  token = (await request(url, requestToken)).value;
  if (!token) throw new Error("Forgejo returned no version writer credential");
  console.log(`::add-mask::${token}`);
}

const result = spawnSync(
  "pnpm",
  [
    "exec",
    "release-tools",
    "release",
    "version",
    "--repository",
    repository,
    "--forgejo",
    api,
    "--remote",
    `${server}/${repository}.git`,
    "--version-command",
    "pnpm release:version",
    "--allow",
    "crates/rex-client/Cargo.toml,crates/rex-server-admin/Cargo.toml,Cargo.lock,spec/src/architecture.md",
    ...(apply ? ["--apply"] : []),
  ],
  {
    stdio: "inherit",
    env: { ...environment, READ_TOKEN: "", FORGEJO_TOKEN: token },
  },
);
if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
