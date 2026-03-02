# Security Analysis (2026-03-02)

This review focuses on remote control abuse, privilege escalation, command/code execution, injection, unsafe file edits, and malware/spyware risk signals.

## Scope Reviewed

- `src/bot/index.ts`
- `src/services/cdpService.ts`
- `src/services/workspaceService.ts`
- `src/middleware/sanitize.ts`
- `src/middleware/auth.ts`
- `src/bin/commands/doctor.ts`
- `src/services/processManager.ts`
- `tests/services/cdpService.security.test.ts`
- `tests/middleware/sanitize.test.ts`

## Findings Summary

### 1) Remote control exposure

**Current controls**
- Telegram access is restricted to `ALLOWED_USER_IDS` (whitelist model).
- The bot uses long polling (no inbound webhook server).
- CDP communication targets localhost (`127.0.0.1` ports).

**Assessment**
- Reasonable for single-user local operation.
- Main risk remains token compromise or accidental user-id overexposure.

### 2) Privilege escalation risk

**Current controls**
- No `sudo`/privileged helper logic in reviewed code.
- Process execution uses `spawn(command, args)` (safer than shell-based `exec`).

**Assessment**
- No direct privilege escalation path identified in reviewed files.
- Process runs with current OS user privileges; compromise impact equals that user.

### 3) Command/code execution & injection

**Current controls**
- Core operation intentionally injects prompts into Antigravity via CDP.
- No `child_process.exec` use in source (and test coverage asserts this expectation).

**Assessment**
- This is intentionally a remote-control system; command execution in target assistant is expected behavior.
- Security boundary depends on trusted Telegram identity + local machine trust.

### 4) File edits outside intended locations

**Current controls**
- Path traversal checks use `path.resolve` + relative path guard in `resolveSafePath`.
- Workspace paths are resolved relative to `WORKSPACE_BASE_DIR`.

**Assessment**
- Direct `../` traversal is blocked.
- **Concern:** symlink escape scenarios are not explicitly addressed (path may resolve inside base dir but point outside via symlink at filesystem level).

### 5) Crypto-mining / malware / spyware indicators

**Current controls**
- No telemetry pipeline found in reviewed scope.
- No hidden outbound C2-like networking in reviewed files (Telegram API + local CDP are expected channels).
- No suspicious persistence/autorun behavior identified in reviewed scope.

**Assessment**
- No explicit miner/spyware logic observed in reviewed source scope.
- Dependency supply-chain risk still applies (see dependency findings below).

## Additional Concern: Dependency vulnerability

`npm audit` currently reports **1 high severity** transitive vulnerability:
- `minimatch` ReDoS advisory chain in dev dependency tree (`glob` / `test-exclude` paths)

This appears non-runtime for production bot execution, but should still be remediated to reduce build/test-time risk.

## Recommendations

1. Keep `ALLOWED_USER_IDS` strictly minimal (single account where possible).
2. Rotate Telegram bot token immediately if leaked or reused elsewhere.
3. Add symlink-aware path-hardening for workspace operations (validate resolved real path where applicable).
4. Add a `remoat doctor` security check for sensitive file permissions (`.env`, config file).
5. Upgrade or override vulnerable transitive dependencies to clear `minimatch` advisory.
6. Run periodic dependency and secret scanning in CI (`npm audit`, CodeQL, secret scanning).

## Residual Risk (by design)

Remoat is intentionally a high-trust local remote-control tool. If an attacker gains access to:
- allowed Telegram identity, or
- bot token + allowed user ID context, or
- local machine account,

they can drive Antigravity actions in local workspaces. This is expected architecture risk and should be managed operationally (token hygiene, endpoint hardening, least privilege OS account, and workspace isolation).
