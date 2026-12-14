# verdict

> **Stack note:** Experimental capability-pinning prototype in maintenance mode. For general agent guardrails, start with [vibeguard](https://github.com/majiayu000/vibeguard); for skill discovery, start with [claude-skill-registry](https://github.com/majiayu000/claude-skill-registry).

[![CI](https://github.com/majiayu000/verdict/actions/workflows/ci.yml/badge.svg)](https://github.com/majiayu000/verdict/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Pin an AI agent skill's true capabilities, then catch it changing (drift / rug-pull) or misbehaving at runtime.**

Local-first, Rust, for Claude Code & Codex.

---

## What verdict is

verdict turns a skill's claim + its real code into a **Capability Contract**, pins the skill's content hash, and uses that contract for two things static scanners do not do:

1. **Content-hash drift detection** — detect when a skill you already approved changes after install (the attack vector behind the CSO "passed all scans, then switched payload" incident).
2. **Runtime trajectory judgment** — audit an agent session's actual behavior against the pinned contract to catch overreach, plan drift, and the knowing-doing gap.

The same contract feeds both phases. That install → runtime continuity is verdict's core idea.

## What verdict is not

verdict is **not** yet another `declared-vs-actual` static scanner. Tools like NVIDIA SkillSpector and Cisco AI Defense already do that. verdict treats that comparison as a way to build the contract; its contribution is pinning and enforcing that contract over time.

## Install

```bash
cargo install --path .
# or use a prebuilt release once available
```

## Quick start

```bash
# Generate a Capability Contract from a skill
verdict scan ~/.claude/skills/some-skill

# Pin it — record the content hash so drift can be detected
verdict pin ~/.claude/skills/some-skill

# Watch for drift
verdict watch

# Audit a runtime trajectory (events.jsonl)
verdict audit ~/.vibeguard/events.jsonl
```

## Data model

```jsonc
{
  "skill_id": "some-skill",
  "content_hash": "sha256:...",
  "declared": { "allowed_tools": ["Read", "Bash"] },
  "actual":   { "network": false, "subprocess": false, "secret_access": false },
  "verdict":  "match"
}
```

The contract lives at `.verdict/contracts/<content_hash>.json` and is the baseline for both drift detection and runtime audits.

## Status

This is early work. MVP scope is intentionally tiny:

- [x] `verdict scan` — contract generation
- [ ] `verdict pin` — hash pinning
- [ ] `verdict watch` — drift detection
- [ ] `verdict attest` — provenance signing
- [ ] `verdict audit` — runtime trajectory judgment

## Roadmap

See [SPEC.md](SPEC.md) for design rationale, threat model, and milestones.

## License

MIT — see [LICENSE](LICENSE).
