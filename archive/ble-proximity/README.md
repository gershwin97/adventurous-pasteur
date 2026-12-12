# Archived: custom BLE proximity check (superseded)

This directory preserves the original hand-rolled BLE proximity mechanism.
It is **not part of the current design** and none of it is built or run.
The current design is
[docs/dual-signature-device-binding.md](../../docs/dual-signature-device-binding.md):
synced passkey + unique authorized-device signature + **system caBLE**
proximity during the hybrid passkey ceremony.

## Original design

The first PoC tried to prove "the phone is physically near the computer"
itself, because the passkey assertion was relayed through a WebSocket
tunnel and the browser ceremony was mocked:

1. Browser and phone paired over a WebSocket tunnel using a QR token
   (`sessionId:psk:host:port:username:ceremonyType`); the phone derived
   `SHA-256(sessionId + psk)` as a session token hash.
2. The iOS app (`BLEAdvertiser.swift`, archived here) used
   `CBPeripheralManager` to advertise a custom 128-bit service UUID
   derived deterministically from the first 32 hex chars of that hash
   (iOS peripherals cannot put arbitrary service data in advertisements,
   hence the derived-UUID trick).
3. The backend, which had to run on a Mac, compiled and spawned
   `ble_scanner.swift` (archived here), a macOS CoreBluetooth CLI that
   scanned for exactly that UUID for 10 seconds and printed
   `{"hash": ..., "rssi": ...}` lines to stdout.
4. `poc-stuck-backend/server.js` spawned the scanner when the browser sent
   `start-proximity`, compared RSSI against `PROXIMITY_RSSI_THRESHOLD`
   (default −75 dBm), and broadcast `proximity-verified` /
   `proximity-error` / `proximity-timeout` to browser and phone.
   A simulator bypass (`ALLOW_SIMULATED_BLE=true`) auto-verified proximity
   for the web simulator / iOS Simulator. See
   [backend-proximity-logic.md](backend-proximity-logic.md) for the removed
   server logic in detail.

## Why it was removed

- **The system already does this.** In a real cross-device (hybrid)
  passkey ceremony, the platform FIDO stack performs the caBLE proximity
  check itself (QR code + BLE advertisement + encrypted tunnel). A second,
  custom BLE check adds no security once the real hybrid ceremony is used.
- **It chained the backend to a Mac.** The scanner needed CoreBluetooth on
  the server host, so the RP server could not be deployed to a normal
  cloud/Windows/Linux host. With system caBLE, proximity happens between
  the browser machine and the phone; the server needs no Bluetooth.
- **It proved the wrong thing weakly.** RSSI thresholds are noisy and the
  advertisement was unauthenticated; the replacement design gets its
  device guarantee from a non-exportable Secure Enclave / StrongBox key
  signature plus App Attest / Play Integrity, and its proximity guarantee
  from the system hybrid ceremony.
- **It only worked for the mocked ceremony.** Once the browser uses real
  WebAuthn with `hints: ["hybrid"]`, the phone's role is the
  authorized-device approval (number match + Face ID + device signature),
  not BLE advertising.

Note the residual caveat recorded in the design doc: the server cannot
cryptographically tell a hybrid ceremony from a local one, so the
proximity guarantee rests on deployment constraints (desktop holds no
usable local passkey copy) plus browser guidance. The device-signature
binding is unaffected.

## Contents

| File | Was | Role |
|---|---|---|
| `BLEAdvertiser.swift` | `mobile/ios/AuthenticatorApp/BLEAdvertiser.swift` | iOS `CBPeripheralManager` advertiser of the derived service UUID |
| `ble_scanner.swift` | `poc-stuck-backend/ble_scanner.swift` | macOS CoreBluetooth scanner CLI spawned by the backend |
| `backend-proximity-logic.md` | `poc-stuck-backend/server.js` (proximity parts) | Summary/excerpt of the removed server-side logic |

## How to restore (if ever needed)

1. Copy `BLEAdvertiser.swift` back to `mobile/ios/AuthenticatorApp/`
   (the Xcode target uses a file-system-synchronized group, so it is
   picked up automatically) and re-add the `BLEAdvertiser.shared`
   start/stop calls in `ContentView` (start on tunnel connect with
   `SHA-256(sessionId + psk)` hex, stop on disconnect/reset).
2. Re-add `NSBluetoothAlwaysUsageDescription` /
   `NSBluetoothPeripheralUsageDescription` to `mobile/ios/Info.plist` and
   the `INFOPLIST_KEY_NSBluetooth*` build settings in
   `project.pbxproj`.
3. Copy `ble_scanner.swift` back to `poc-stuck-backend/`, restore the
   server logic described in `backend-proximity-logic.md`
   (compile-on-boot, `start-proximity` handling, RSSI threshold,
   `proximity-*` events, simulator bypass), and run the backend on a Mac
   with Bluetooth permission.
4. Restore the browser side: send `start-proximity` with the token hash
   and render the `proximity-*` events.
