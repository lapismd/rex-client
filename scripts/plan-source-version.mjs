import { execFileSync } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";

const repository = "lapismd/rex-client";
const server = "https://code.ju.ma";
const api = `${server}/api/v1/`;
const environment = process.env;
const automatic = environment.GITHUB_EVENT_NAME === "push";
const apply =
  automatic ||
  (environment.GITHUB_EVENT_NAME === "workflow_dispatch" &&
    environment.APPLY_VERSION === "true");

async function request(url, bearer) {
  const response = await fetch(url, {
    headers: { Authorization: `Bearer ${bearer}` },
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
  });
  if (!response.ok)
    throw new Error(`Forgejo request failed (${response.status})`);
  return response.json();
}

if (
  environment.GITHUB_REPOSITORY !== repository ||
  environment.GITHUB_REF !== "refs/heads/main" ||
  (!automatic && environment.GITHUB_EVENT_NAME !== "workflow_dispatch") ||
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

function version(token, write) {
  const output = execFileSync(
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
      ...(write ? ["--apply"] : []),
    ],
    {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "inherit"],
      env: { ...environment, READ_TOKEN: "", FORGEJO_TOKEN: token },
    },
  );
  const result = JSON.parse(output);
  console.log(JSON.stringify(result));
  return result;
}

const plan = version(environment.READ_TOKEN, false);
if (plan.base !== main.commit.id)
  throw new Error("Version plan differs from the admitted main revision");
if (!apply || plan.status === "no-changesets") process.exit(0);
if (plan.status !== "planned") throw new Error("Unexpected version plan");

const audience = environment.VERSION_REPOSITORY_AUDIENCE;
const requestUrl = environment.ACTIONS_ID_TOKEN_REQUEST_URL;
const requestToken = environment.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
if (!audience || !requestUrl || !requestToken)
  throw new Error("Configure the dedicated Forgejo version writer integration");

const deadline = Date.now() + 35 * 60_000;
for (;;) {
  const current = await request(
    `${root}/branches/main`,
    environment.READ_TOKEN,
  );
  if (current.commit.id !== main.commit.id) {
    console.log("A newer protected-main revision superseded the version plan");
    process.exit(0);
  }
  if (!current.protected || current.user_can_push)
    throw new Error("The version source must remain protected main");
  const checks = await request(
    `${root}/commits/${main.commit.id}/status`,
    environment.READ_TOKEN,
  );
  const verify = checks.statuses.find(
    (check) => check.context === "Rex Client CI / Verify Rex Client (push)",
  );
  if (verify?.status === "success") break;
  if (
    !automatic ||
    (verify && verify.status !== "pending") ||
    Date.now() >= deadline
  )
    throw new Error(
      "The exact main Rust check must pass before preparing a version PR",
    );
  await delay(20_000);
}

const url = new URL(requestUrl);
url.searchParams.set("audience", audience);
const { value: token } = await request(url, requestToken);
if (typeof token !== "string" || !/^[A-Za-z0-9._-]+$/.test(token))
  throw new Error("Forgejo returned no version writer credential");
console.log(`::add-mask::${token}`);
version(token, true);
