# Contributing to `@kviria/hexpack`

Contributions that improve spec compliance, performance, safety, or documentation are welcome.

## Design Rules

- **Zero runtime dependencies** in `package.json` (`dependencies` must stay absent).
- **Pure Web Standards** in core (`src/index.ts`); Node-specific helpers live strictly under `src/node.ts` (`@kviria/hexpack/node`) and `bin/`.
- **Spec-first binary changes:** any change to wire layout must match `SPEC.md` and preserve backwards compatibility within `HPK1` v1.
- **Strict TypeScript:** `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, and zero ESLint warnings.

## Local Verification

```bash
npm install
npm run check
npm run bench
```

All pull requests must pass `npm run check` (`typecheck`, `lint`, `vitest`, dual ESM+CJS `build`) across Node 20, 22, and 24.
