// Builds the publishable @shownform/mcp package into dist/.
//
// Bundles src/server.ts (receipt verifier and its crypto deps included) into
// one ESM file and writes a publish manifest beside it whose only runtime
// dependencies are the MCP SDK and zod. Publish with
// `npm publish ./dist --access public`.

import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** Name in the official MCP Registry; must equal server.json's name. */
export const MCP_NAME = "com.shownform/mcp";

export const REPOSITORY_URL = "https://github.com/Dewars30/shownform-mcp";

interface DevManifest {
  name: string;
  version: string;
  license: string;
  dependencies: Record<string, string>;
}

/** Packages left as real npm dependencies; everything else is bundled. */
const EXTERNAL = ["@modelcontextprotocol/sdk", "zod"] as const;

export async function buildMcpPackage(outDir = join(root, "dist")): Promise<string> {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as DevManifest;

  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });

  await build({
    entryPoints: [join(root, "src", "server.ts")],
    outfile: join(outDir, "server.js"),
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node22",
    external: [...EXTERNAL],
    banner: { js: "#!/usr/bin/env node" },
    legalComments: "linked",
    logLevel: "silent",
  });
  chmodSync(join(outDir, "server.js"), 0o755);

  const dependencies: Record<string, string> = {};
  for (const dep of EXTERNAL) {
    const version = manifest.dependencies[dep];
    if (version === undefined) throw new Error(`${dep} missing from package.json dependencies`);
    dependencies[dep] = version;
  }

  const publishManifest = {
    name: manifest.name,
    version: manifest.version,
    description:
      "MCP server for ShownForm: submit forms from an AI agent and get a signed, verifiable receipt back.",
    license: manifest.license,
    homepage: "https://shownform.com/docs",
    repository: { type: "git", url: `git+${REPOSITORY_URL}.git` },
    bugs: { url: `${REPOSITORY_URL}/issues` },
    keywords: ["mcp", "model-context-protocol", "forms", "form-backend", "receipts", "ai-agents"],
    mcpName: MCP_NAME,
    type: "module",
    // No "./" prefix: npm 11 drops a bin written as "./server.js" at publish time.
    bin: { "shownform-mcp": "server.js" },
    files: ["server.js", "server.js.LEGAL.txt", "README.md", "LICENSE"],
    engines: { node: ">=22" },
    dependencies,
  };
  writeFileSync(join(outDir, "package.json"), `${JSON.stringify(publishManifest, null, 2)}\n`);
  for (const f of ["README.md", "server.json", "LICENSE"]) {
    copyFileSync(join(root, f), join(outDir, f));
  }
  return outDir;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const out = await buildMcpPackage();
  process.stdout.write(`built ${out}\n`);
}
