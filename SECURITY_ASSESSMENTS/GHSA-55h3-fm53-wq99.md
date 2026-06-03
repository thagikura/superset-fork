<!--
Licensed to the Apache Software Foundation (ASF) under one
or more contributor license agreements.  See the NOTICE file
distributed with this work for additional information
regarding copyright ownership.  The ASF licenses this file
to you under the Apache License, Version 2.0 (the
"License"); you may not use this file except in compliance
with the License.  You may obtain a copy of the License at

  http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an
"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
KIND, either express or implied.  See the License for the
specific language governing permissions and limitations
under the License.
-->

# Security Assessment: GHSA-55h3-fm53-wq99

**Package:** `eslint-plugin-i18n-strings`
**Advisory:** https://github.com/advisories/GHSA-55h3-fm53-wq99
**Reported Severity:** Critical
**Ecosystem:** npm
**Malicious Versions:** 100.0.0, 100.0.1 (published to npm registry)
**Patched Version:** None available

## Advisory Summary

GHSA-55h3-fm53-wq99 (also tracked as MAL-2025-3935) identifies **malicious code**
published to the npm registry under the package name `eslint-plugin-i18n-strings`
at versions 100.0.0 and 100.0.1. The malicious package communicates with a domain
associated with malicious activity and could lead to full system compromise if
installed. This is a **supply-chain / name-squatting attack**, not a vulnerability
in a legitimate upstream package.

## Exposure Analysis

### How This Codebase Uses `eslint-plugin-i18n-strings`

This project uses a **local, first-party ESLint plugin** with the same name.
It is **not** the npm registry package targeted by the advisory.

| Aspect | Detail |
|---|---|
| **Install source** | `"file:eslint-rules/eslint-plugin-i18n-strings"` (local path) |
| **Resolved in lockfile** | `"resolved": "eslint-rules/eslint-plugin-i18n-strings"`, `"link": true` |
| **Local version** | 1.0.0 |
| **Source location** | `superset-frontend/eslint-rules/eslint-plugin-i18n-strings/index.ts` |
| **Dependencies** | None (empty `"dependencies": {}`) |
| **Dev-only** | Yes (`"dev": true` in lockfile) |

The local plugin provides two custom ESLint rules:

1. **`no-template-vars`** — Disallows JavaScript template-literal variables inside
   `t()` and `tn()` translation calls. Prevents runtime interpolation bugs with
   Flask-babel's static translation system.
2. **`sentence-case-buttons`** — Enforces sentence-case text for button labels
   in translation calls.

### Files That Reference the Plugin

- `superset-frontend/package.json` (line 328) — declares the local dependency
- `superset-frontend/.eslintrc.js` (lines 137, 151, 498) — loads the plugin and enables rules
- `superset-frontend/.eslintrc.minimal.js` (lines 59, 72, 99) — same for the minimal config
- `superset-frontend/eslint-rules/eslint-plugin-i18n-strings/` — plugin source code

### Production Reachability

**None.** The plugin is:

- A **devDependency** used only during linting (static analysis at build time).
- **Never bundled** into the frontend production build.
- **Never executed** at runtime by end users.
- Contains **no network calls**, no `fs` operations beyond what ESLint provides,
  and no dynamic code evaluation.

## Risk Level: NOT AFFECTED

This codebase is **not affected** by GHSA-55h3-fm53-wq99.

The advisory targets a malicious package published to the public npm registry.
This repository uses a local first-party plugin loaded via `file:` protocol,
which is resolved from the repository's own source tree — npm never fetches
the package from the registry.

The `package-lock.json` confirms the resolution:

```json
"node_modules/eslint-plugin-i18n-strings": {
  "resolved": "eslint-rules/eslint-plugin-i18n-strings",
  "link": true
}
```

Because `resolved` points to a local path (not an npm registry URL) and `link`
is `true`, `npm install` creates a symlink rather than downloading anything.

## Potential Future Risks

While the codebase is safe, there are two scenarios that could change this:

1. **Accidental registry install:** If a developer runs
   `npm install eslint-plugin-i18n-strings` without the `file:` specifier, npm
   would fetch the malicious package from the public registry.

2. **Lockfile tampering:** If `package-lock.json` is modified (manually or via
   a compromised CI step) to change the `resolved` field from the local path to
   a registry URL, the malicious version could be installed.

## Recommended Actions

1. **No immediate action required** — the codebase does not use the malicious
   npm package.

2. **Consider renaming the local plugin** to avoid name collision with the
   malicious npm package. For example:
   - `eslint-plugin-superset-i18n` or
   - `@superset-ui/eslint-plugin-i18n-strings`

   This eliminates any confusion between the local plugin and the malicious
   registry package, and prevents accidental installation from npm.

3. **Pin with an `.npmrc` override (optional):** Add a registry override to
   ensure this package name always resolves locally:
   ```ini
   # .npmrc
   @superset:registry=file:eslint-rules
   ```
   Or use npm `overrides` in `package.json` to enforce the local resolution.

4. **Audit CI pipelines:** Verify that CI/CD pipelines use `npm ci` (which
   respects the lockfile exactly) rather than `npm install` (which may
   re-resolve packages).

5. **Monitor the advisory:** If npm removes the malicious versions from the
   registry, the name-collision risk decreases. Track the advisory status at:
   https://github.com/advisories/GHSA-55h3-fm53-wq99

## Dependency Replacement Assessment

**The dependency cannot and should not be "replaced"** — it is already a local,
first-party plugin specific to Superset's codebase. There is no upstream package
to migrate away from. The plugin's functionality (enforcing translation string
conventions) is project-specific and not available from any third-party package.

If removal is desired, the two ESLint rules (`no-template-vars` and
`sentence-case-buttons`) could alternatively be enforced by:

- An OXC lint rule (if/when OXC supports custom rules)
- A custom ESLint flat-config rule defined inline
- Manual code review conventions

However, removing the plugin provides no security benefit since the local code
is safe.
