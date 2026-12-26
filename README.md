# Discord Admin Suite

Local-first, multi-server, air-gapped Discord desktop workbench built with **Tauri v2**, **Rust**, and **Svelte 5** for media harvesting, two-phase message purging, and human-readable audit log inspection and export.

## Core Architecture & Security Invariants

- **Zero-Secret Vault Hallway**: Server metadata lives in `<app_config_dir>/vaults.json` (`0` secrets); bot tokens are stored exclusively in the native OS Keyring (`windows-native` / `sync-secret-service`).
- **One Safe Open (`ContextLease`)**: At most one server safe may be leased at a time. Tokens reside strictly in `Zeroizing<String>` RAM, are redacted in `Debug`, and are wiped on `"Close Safe"` after all in-flight tasks drain.
- **Server Context Firewall**: Every Discord REST v10 call, channel scan, media harvest, message purge, and audit log export is fenced by `(lease_epoch, guild_id, channel_id)`.
- **Two-Phase Safe Purge**: Enforces `<guild_id_last4>/#<channel-name>` confirmation, pre-flight channel permission checks (`VIEW_CHANNEL`, `READ_MESSAGE_HISTORY`, `MANAGE_MESSAGES`), pinned message protection by default, `<14d` bulk (`2..=100`) vs. `>=14d` throttled single delete, and a strict Phase 1 backup barrier before any deletion.
- **Human-Readable Audit Log & Provenance Exports**: Decodes Discord audit logs with entity resolution and exports provenance-stamped JSON and formula-neutralized RFC-4180 CSV files into each server's jailed export folder.

## Development & Verification

```powershell
# Install frontend dependencies
npm ci

# Frontend type-check, build, and Vitest unit/component suite
npm run build
npm test

# Rust clippy (zero warnings, zero unwrap/expect) and unit/integration tests
npm run lint:backend
npm run test:backend

# Playwright Chromium E2E suite
npm run test:e2e
```

## Roadmap

See [docs/planning/v0.1.0-roadmap.md](docs/planning/v0.1.0-roadmap.md) for the flagship milestone roadmap and release criteria.
