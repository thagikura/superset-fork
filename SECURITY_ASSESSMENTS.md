# Security Vulnerability Assessments

This document tracks security advisories relevant to dependencies in this
repository, along with exposure analysis and recommended actions.

---

## GHSA-55h3-fm53-wq99 — Malicious code in `eslint-plugin-i18n-strings` (npm)

| Field | Value |
|-------|-------|
| **Advisory** | <https://github.com/advisories/GHSA-55h3-fm53-wq99> |
| **Severity** | Critical |
| **Affected versions** | 100.0.0, 100.0.1 (npm registry) |
| **Patched version** | None (malicious package — no safe registry version exists) |
| **Ecosystem** | npm |
| **Date assessed** | 2026-06-03 |

### Summary

The npm package `eslint-plugin-i18n-strings` versions 100.0.0 and 100.0.1
published to the public npm registry contain malicious code that communicates
with domains associated with malicious activity. Any machine that installs these
versions should be considered compromised (see [OSV MAL-2025-3935](https://osv.dev/vulnerability/MAL-2025-3935)).

### Exposure Analysis

**Risk to this codebase: NONE (not affected)**

This repository uses a **local, in-house implementation** of
`eslint-plugin-i18n-strings` that shares only the package name with the
malicious npm registry package. The two are completely unrelated codebases.

#### Evidence

1. **Local file reference (not npm registry)**
   `superset-frontend/package.json` declares the dependency as:
   ```json
   "eslint-plugin-i18n-strings": "file:eslint-rules/eslint-plugin-i18n-strings"
   ```
   The `file:` protocol resolves to a local directory — npm never contacts the
   registry to install this package.

2. **Local source is benign**
   The local plugin lives at
   `superset-frontend/eslint-rules/eslint-plugin-i18n-strings/` and contains
   152 lines of custom ESLint rules authored by the Apache Superset project:
   - `no-template-vars` — prevents variables in translation template strings
   - `sentence-case-buttons` — enforces sentence case for button text

3. **Dev-only dependency**
   The plugin is used exclusively during linting (development/CI). It is never
   bundled into production builds and does not execute at runtime.

4. **Version mismatch**
   The local package is version `1.0.0`; the malicious versions are `100.0.0`
   and `100.0.1`.

#### Files that reference this package

| File | Usage |
|------|-------|
| `superset-frontend/package.json:328` | Dependency declaration (`file:` reference) |
| `superset-frontend/.eslintrc.js:137,151,498` | Plugin registration and rule configuration |
| `superset-frontend/.eslintrc.minimal.js:59,72,99` | Plugin registration and rule configuration |
| `superset-frontend/eslint-rules/eslint-plugin-i18n-strings/index.ts` | Plugin source (local) |
| `superset-frontend/eslint-rules/eslint-plugin-i18n-strings/no-template-vars.test.ts` | Plugin tests (local) |

### Risk Level

**No risk.** The advisory targets a malicious squatted package on the npm
registry. This codebase references a local directory via `file:` protocol and
never installs from the registry. The vulnerability is not reachable.

### Recommended Actions

1. **No immediate action required.** The codebase is not affected.

2. **Preventive measure — consider renaming the local plugin** to avoid
   name-collision confusion with the malicious registry package. For example:
   - `@superset-ui/eslint-plugin-i18n-strings` (scoped package)
   - `eslint-plugin-superset-i18n` (unique name)

   This is optional but eliminates any future risk of accidental registry
   resolution (e.g., if the `file:` prefix is inadvertently removed during a
   refactor).

3. **Pin resolution in `.npmrc` (optional)**
   Adding the following to `superset-frontend/.npmrc` would explicitly prevent
   npm from ever resolving this package name from the registry:
   ```ini
   # Block resolution of squatted package name from public registry
   # See GHSA-55h3-fm53-wq99
   @eslint-plugin-i18n-strings:registry=https://invalid.local
   ```

4. **Dependency cannot be removed.** The plugin provides essential lint rules
   for translation string quality. It should remain as a local `file:` dependency.

### Conclusion

The vulnerability scanner flags this package by name, but this codebase uses a
local implementation unrelated to the malicious npm package. No code changes are
required to remediate this advisory. The `file:` protocol reference ensures the
malicious registry versions are never installed.
