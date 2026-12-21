import { readFileSync, writeFileSync } from "node:fs";

const { version, private: privatePackage } = JSON.parse(
  readFileSync("package.json", "utf8"),
);
if (!privatePackage || !/^\d+\.\d+\.\d+$/.test(version))
  throw new Error("Expected a stable private source version");

const crates = ["rex-client", "rex-server-admin"];
const lockPath = "Cargo.lock";

function replaceVersion(contents, pattern, file) {
  if ([...contents.matchAll(pattern)].length !== 1)
    throw new Error(`Expected one matching version entry in ${file}`);
  return contents.replace(pattern, (_, start, end) => start + version + end);
}

let lock = readFileSync(lockPath, "utf8");
const updates = crates.map((crate) => {
  const file = `crates/${crate}/Cargo.toml`;
  const manifest = readFileSync(file, "utf8");
  const manifestVersion = new RegExp(
    `(^\\[package\\]\\nname = "${crate}"\\nversion = ")[^"]+(")`,
    "gm",
  );
  const lockVersion = new RegExp(
    `(^\\[\\[package\\]\\]\\nname = "${crate}"\\nversion = ")[^"]+(")`,
    "gm",
  );
  lock = replaceVersion(lock, lockVersion, lockPath);
  return [file, replaceVersion(manifest, manifestVersion, file)];
});
for (const [file, contents] of updates) writeFileSync(file, contents);
writeFileSync(lockPath, lock);

const chapter = "spec/src/architecture.md";
const contents = readFileSync(chapter, "utf8");
const versionMarker = /^(Cargo package version: )\d+\.\d+\.\d+(\.)$/gm;
writeFileSync(chapter, replaceVersion(contents, versionMarker, chapter));
