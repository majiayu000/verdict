# Contributing to verdict

Thanks for considering a contribution. This project moves fast; small, focused PRs are easier to review than broad refactors.

## Development

```bash
git clone https://github.com/majiayu000/verdict.git
cd verdict
cargo test           # run unit + integration tests
cargo build --release
```

## Scope

verdict is intentionally scoped to "pin a skill contract, detect drift, and judge runtime behavior". If your change expands scope, open an issue first.

## Commit conventions

- First line explains **why**, not just what.
- Avoid AI markers or `Co-Authored-By` lines.
- Rebase your branch on `main` before opening a PR.

## Security

If you discover a security issue, see [SECURITY.md](SECURITY.md).
