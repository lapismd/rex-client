import {
  defineConfig,
  singleIdVerification,
  tableRequirements,
} from "@lapismd/spec-validator";

export default defineConfig(tableRequirements(), {
  name: "rex-client",
  idPattern: /^RXC-[A-Z]+-\d{3}$/,
  tableSection: "Requirements",
  ruleIds: {
    summary: "RXC-GOV-001",
    governance: "RXC-GOV-003",
    verification: "RXC-GOV-003",
    book: "RXC-GOV-001",
    bookIgnore: "RXC-GOV-001",
    specFirst: "RXC-GOV-002",
    internal: "RXC-GOV-003",
  },
  validators: {
    summary: true,
    governance: {
      extras: ["AGENTS.md", "README.md"],
      normative: true,
      proseLimits: false,
      acceptance: false,
      references: true,
      changeMap: true,
    },
    verification: singleIdVerification({
      headers: {
        ids: ["ID"],
        status: ["Status"],
        evidence: ["Evidence"],
        required: [],
      },
      statuses: ["Implemented", "Planned"],
    }),
    book: true,
    specFirst: {
      dependencyUpdates: true,
      mode: "mapped",
      canonicalPattern:
        "^spec/src/(?:index|architecture|control|data|view|transport|security|spec-governance)\\.md$",
      ignore: [
        "(^|/)node_modules/",
        "(^|/)target/",
        "^spec/book/",
        "^spec/src/(?:SUMMARY|verification)\\.md$",
      ],
      rules: [
        {
          pattern:
            "^crates/rex-client/src/(?:control|protocol|methods|ordered|error|server)\\.rs$",
          chapters: ["spec/src/control.md"],
        },
        {
          pattern:
            "^crates/rex-client/src/(?:handshake|snapshot|apc|stream)\\.rs$",
          chapters: ["spec/src/data.md"],
        },
        {
          pattern: "^crates/rex-server-admin/src/",
          chapters: ["spec/src/control.md", "spec/src/security.md"],
        },
        {
          pattern: "^crates/rex-client/src/view\\.rs$",
          chapters: ["spec/src/view.md"],
        },
        {
          pattern:
            "^crates/rex-client/src/(?:transport|socket_path|testkit)\\.rs$",
          chapters: ["spec/src/transport.md"],
        },
        {
          pattern:
            "^(?:Cargo\\.(?:toml|lock)$|crates/(?:rex-client|rex-server-admin)/Cargo\\.toml$|crates/rex-client/src/lib\\.rs$|package\\.json$|README\\.md$|NOTICE\\.md$|LICENSE\\.md$)",
          chapters: ["spec/src/architecture.md"],
        },
        {
          pattern:
            "^(?:spec-validator\\.config\\.mjs$|AGENTS\\.md$|pnpm-workspace\\.yaml$|spec/book\\.toml$|\\.gitignore$|\\.prettierignore$|\\.(?:github|forgejo)/|(?:mise\\.(?:toml|lock)|rust-toolchain\\.toml|turbo\\.json|release-tools\\.doctor\\.json)$|scripts/)",
          chapters: ["spec/src/spec-governance.md"],
        },
      ],
      protected: [
        "^(?:crates/(?:rex-client|rex-server-admin)/(?:src/|Cargo\\.toml$)|Cargo\\.(?:toml|lock)$|package\\.json$|README\\.md$|NOTICE\\.md$|LICENSE\\.md$|AGENTS\\.md$|spec-validator\\.config\\.mjs$|pnpm-workspace\\.yaml$|spec/book\\.toml$|\\.gitignore$|\\.prettierignore$|\\.(?:github|forgejo)/|(?:mise\\.(?:toml|lock)|rust-toolchain\\.toml|turbo\\.json|release-tools\\.doctor\\.json)$|scripts/)",
      ],
    },
  },
  check: {
    lanes: [{ name: "tests", command: "pnpm", args: ["test"] }],
    build: true,
    first: true,
  },
});
