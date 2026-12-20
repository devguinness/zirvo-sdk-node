# Changelog

## 1.0.2 — 2026-12-20

Secure installation and credential persistence: explicit `stateFile` /
`ZIRVO_STATE_FILE` on a persistent private volume (atomic 0600 writes,
enroll lock, restart and rotation support), async `onCredential` awaited in
isolation, concurrent-start protection, HTTPS-only credential transport
except localhost, and corrected CommonJS/ESM examples with middleware
registered before routes and non-blocking startup.

## 1.0.1 — 2026-12-19

License change: proprietary Zirvo SDK License replaces MIT. No code changes.

## 1.0.0 — 2026-12-17

Initial release: enroll, heartbeat, dependency inventory with OSV matching, auth/error events with secret redaction, configuration posture, opt-in protective actions (born alert-only), Ed25519-signed commands, silent failure.
