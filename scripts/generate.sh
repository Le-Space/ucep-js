#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# src/pb/messages.proto (a copy of ucep-spec's) → src/pb/messages.js:
# protons writes TypeScript, esbuild strips the types. Run after the spec's
# messages.proto changes: npm run generate
#
# The generated code takes its enum codec from src/pb/enumeration.js, not from
# protons-runtime: a decoder must not fail on an enum value it does not know
# (ucep.md §10), and protons-runtime's does. This script fails when the import
# it rewrites is not there, so that a new protons cannot bring the strict
# decoder back unnoticed.
set -euo pipefail
cd "$(dirname "$0")/.."
npx protons src/pb/messages.proto
npx esbuild src/pb/messages.ts --format=esm --target=es2022 --outfile=src/pb/messages.js --log-level=warning
rm src/pb/messages.ts
node --input-type=module <<'JS'
import { readFileSync, writeFileSync } from 'node:fs';
const file = 'src/pb/messages.js';
const source = readFileSync(file, 'utf8');
const line = /^import \{([^}]*)\} from "protons-runtime";$/m.exec(source);
const names = line?.[1].split(',').map((n) => n.trim()) ?? [];
if (!line || !names.includes('enumeration')) {
	console.error(`${file}: no import of enumeration from protons-runtime to rewrite`);
	process.exit(1);
}
const rest = names.filter((n) => n !== 'enumeration').join(', ');
const rewritten = source.replace(
	line[0],
	`import { ${rest} } from "protons-runtime";\nimport { enumeration } from "./enumeration.js";`
);
if (/\benumeration\b[^\n]*from "protons-runtime"/.test(rewritten)) {
	console.error(`${file}: enumeration is still taken from protons-runtime`);
	process.exit(1);
}
writeFileSync(file, rewritten);
JS
echo "wrote src/pb/messages.js"
