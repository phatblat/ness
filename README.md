# ness

Compiled `PreToolUse` guard for the shared agent harness safety policy.

`ness` evaluates shell commands and file reads/writes against a TOML policy at `~/.config/ness/policy.toml` verified against `~/.local/state/ness/applied.json`, failing closed on any missing, unapplied, or invalid policy.

## Install

```bash
cargo binstall --git https://github.com/phatblat/ness --version 0.5.0 --install-path ~/.local/bin --no-symlinks --locked --no-confirm ness
```

## Development

```bash
just check
```
