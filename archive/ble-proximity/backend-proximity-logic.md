# Removed backend proximity logic (summary)

Excerpt/summary of the custom BLE proximity logic that lived in
`poc-stuck-backend/server.js` before the dual-signature redesign
(see [README.md](README.md) for why it was removed and how to restore).
This is a record of the old behaviour, not code that runs today. The
simulator bypass flag name `ALLOW_SIMULATED_BLE` survives in the new
design, but it now gates *simulated device enrollment/approval*, not BLE.

## Session state

Each WebSocket tunnel session carried, beside the browser/mobile sockets:

```js
{ browserSocket, mobileSocket, expectedTokenHash, proximityVerified: false, scannerProcess: null }
```

`expectedTokenHash` was `SHA-256(sessionId + psk)` hex, computed by the
browser and phone from the QR token; the phone advertised a BLE service
UUID derived from its first 32 hex chars (see `BLEAdvertiser.swift`).

## Compile on boot

`compileSwiftScanner()` ran at server startup (standalone mode): if
`poc-stuck-backend/ble_scanner.swift` was newer than the `ble_scanner`
binary (or the binary was missing), it compiled it with `swiftc` so the
macOS CoreBluetooth helper was ready. This is why the backend had to run
on a Mac.

## Trigger paths

- Browser → server WebSocket message `{event: 'start-proximity', tokenHash}`:
  stored `expectedTokenHash` on the session and started a scan (unless
  proximity was already verified, e.g. by the simulator bypass).
- Mobile connect: if the browser had already initiated scanning
  (`expectedTokenHash` set, not yet verified), the scanner was
  (re)started, so the phone's advertisement would be caught even if the
  first scan began before the app started advertising.
- Simulator bypass: if the mobile client connected with
  `device-type=simulator` (or `simulate=true`) **and**
  `ALLOW_SIMULATED_BLE=true`, the server set `proximityVerified = true`
  after a short delay and broadcast
  `{event: 'proximity-verified', simulated: true}` (mock RSSI −65 dBm in
  the log), then cleaned up any scanner process.

## Physical scan (`startPhysicalBleScanner(sessionId, tokenHash)`)

1. Killed any existing scanner child process for the session.
2. If the `ble_scanner` binary was missing, recompiled it
   (`compileSwiftScanner()`).
3. Spawned `ble_scanner <tokenHash>`; the Swift CLI scanned for the
   derived 128-bit UUID with duplicates allowed, printing one JSON line
   per discovery: `{"hash": "<tokenHash>", "rssi": <int>}`, or
   `{"error": "..."}` for Bluetooth permission/power/support problems,
   and exited with code 1 after a 10-second timeout
   (2 = permission denied, 3 = powered off, 4 = unsupported,
   5 = missing argument).
4. On each stdout line the server parsed the JSON:
   - `error` → broadcast `{event: 'proximity-error', error}` and clean up.
   - `rssi >= PROXIMITY_RSSI_THRESHOLD` (env, default −75) → set
     `proximityVerified = true`, broadcast
     `{event: 'proximity-verified', rssi, simulated: false}`, clean up.
     Weaker readings were logged and scanning continued (continuous RSSI
     updates until the threshold was met or the scanner timed out).
5. On scanner exit: code 1 without verification → broadcast
   `{event: 'proximity-timeout'}`; other non-zero codes →
   `{event: 'proximity-error', error: 'Bluetooth permission denied on host machine'}`.

`cleanupScanner(session)` killed the child process and cleared
`scannerProcess`; it also ran when a session socket closed.

## Events broadcast to browser + phone

| Event | Payload | Meaning |
|---|---|---|
| `proximity-verified` | `{rssi, simulated}` | Advertisement seen at/above threshold, or simulator bypass |
| `proximity-error` | `{error}` | Bluetooth permission/power/support failure |
| `proximity-timeout` | — | No matching advertisement within 10 s |

The browser rendered these as the "BLE Proximity" status row; the iOS app
showed "BLE Proximity: Scanning… / Verified Nearby" and (in the final
iteration) did not block the Face ID approval button on it — the scan ran
in parallel with the approval prompt.
