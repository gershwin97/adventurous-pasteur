import SwiftUI
import UIKit
import LocalAuthentication

/// Authorized-device approval app for the dual-signature design
/// (docs/dual-signature-device-binding.md).
///
/// The passkey ceremony itself is performed by the system hybrid
/// (caBLE) flow on this phone; this app provides the second signature:
/// it scans the session QR code, shows origin / username / time, asks the
/// user to pick the number shown in the browser, and — after Face ID —
/// signs the approval with the Secure Enclave device key plus an App
/// Attest assertion. For register / recover it enrolls this device
/// (device key + App Attest) as the single authorized device.
struct ContentView: View {
    enum Screen {
        case connect, processing, enroll, approve, sent
    }

    struct SessionInfo {
        var ceremonyType: String
        var username: String
        var origin: String
        var matchCode: String?
        var c1: String?
        var c2: String?
        var enrollmentChallenge: String?
        var receivedAt: Date
    }

    @State private var currentScreen: Screen = .connect
    @State private var isShowingScanner = false
    @State private var manualToken = ""
    @State private var errorMessage = ""
    @State private var statusMessage = ""
    @State private var isWorking = false
    @State private var showResetConfirmation = false

    // QR token fields: sessionId:psk:host:port:username:ceremonyType
    @State private var sessionId = ""
    @State private var psk = ""
    @State private var hostIp = ""
    @State private var port = ""
    @State private var username = ""
    @State private var ceremonyType = "login"

    // session-info from the server
    @State private var sessionInfo: SessionInfo? = nil
    @State private var matchOptions: [String] = []
    @State private var selectedMatchCode: String? = nil
    @State private var outcomeConfirmed = false

    @State private var logs: [String] = []

    private let tunnelClient = TunnelClient()
    private let coordinator = TunnelCoordinator()

    var body: some View {
        ZStack {
            Color(red: 13/255, green: 15/255, blue: 20/255)
                .ignoresSafeArea()

            VStack {
                ScrollView {
                    switch currentScreen {
                    case .connect:
                        connectView
                    case .processing:
                        processingView
                    case .enroll:
                        enrollView
                    case .approve:
                        approveView
                    case .sent:
                        sentView
                    }
                }

                logConsoleView
            }
            .padding()
        }
        .onAppear {
            coordinator.onConnect = { self.tunnelClientDidConnect() }
            coordinator.onDisconnect = { self.tunnelClientDidDisconnect() }
            coordinator.onMessage = { text in self.tunnelClientDidReceiveMessage(text: text) }
            coordinator.onError = { error in self.tunnelClientDidEncounterError(error: error) }
            tunnelClient.delegate = coordinator
            log("Authorized-device app ready. Device key present: \(DeviceKeyManager.shared.hasDeviceKey).", type: "[System]")
        }
        .sheet(isPresented: $isShowingScanner) {
            QRScannerView(onScanResult: { scannedCode in
                isShowingScanner = false
                parseAndConnect(scannedCode)
            }, onCancel: {
                isShowingScanner = false
            })
        }
        .confirmationDialog(
            "Reset device binding on this phone?",
            isPresented: $showResetConfirmation,
            titleVisibility: .visible
        ) {
            Button("Delete device key and attestation", role: .destructive) {
                DeviceKeyManager.shared.deleteDeviceKey()
                AppAttestManager.shared.reset()
                log("Local device key and App Attest identity deleted. Re-bind via register / recover.", type: "[System]")
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This phone will no longer be able to approve logins until it is bound again. The server-side binding is not changed by this.")
        }
    }

    // MARK: - Sub-views

    private var connectView: some View {
        VStack(spacing: 24) {
            Spacer().frame(height: 32)

            VStack(spacing: 8) {
                Text("🔑")
                    .font(.system(size: 64))
                Text("Authorized Device")
                    .font(.title)
                    .fontWeight(.bold)
                    .foregroundColor(.white)
                Text("Scan the session QR code shown in the browser")
                    .font(.subheadline)
                    .foregroundColor(.gray)
                    .multilineTextAlignment(.center)
            }

            VStack(alignment: .leading, spacing: 8) {
                Text("SESSION TOKEN")
                    .font(.caption)
                    .fontWeight(.bold)
                    .foregroundColor(.gray)

                TextEditor(text: $manualToken)
                    .font(.system(.body, design: .monospaced))
                    .frame(height: 72)
                    .padding(8)
                    .background(Color.white.opacity(0.04))
                    .cornerRadius(12)
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.white.opacity(0.1), lineWidth: 1))
            }
            .padding()
            .background(Color.white.opacity(0.02))
            .cornerRadius(16)

            Button(action: {
                guard !manualToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    errorMessage = "Please enter a session token."
                    return
                }
                parseAndConnect(manualToken)
            }) {
                Text("Connect via Token")
                    .fontWeight(.bold)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(Color.green)
                    .foregroundColor(.white)
                    .cornerRadius(12)
            }

            Text("OR")
                .font(.caption)
                .foregroundColor(.gray)
                .fontWeight(.bold)

            Button(action: { isShowingScanner = true }) {
                Text("Scan QR Code via Camera")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(Color.white.opacity(0.05))
                    .foregroundColor(.white)
                    .cornerRadius(12)
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.white.opacity(0.1), lineWidth: 1))
            }

            if !errorMessage.isEmpty {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundColor(.red)
                    .multilineTextAlignment(.center)
            }

            Button(action: { showResetConfirmation = true }) {
                Text("Reset device binding on this phone")
                    .font(.caption)
                    .foregroundColor(.gray)
            }
            .padding(.top, 8)
        }
    }

    private var processingView: some View {
        VStack(spacing: 32) {
            Spacer().frame(height: 64)

            ProgressView()
                .scaleEffect(1.5)
                .progressViewStyle(CircularProgressViewStyle(tint: .green))

            VStack(spacing: 8) {
                Text("Connecting…")
                    .font(.title2)
                    .fontWeight(.bold)
                    .foregroundColor(.white)
                Text("Session ID: \(String(sessionId.prefix(8)))…")
                    .font(.system(.caption, design: .monospaced))
                    .foregroundColor(.green)
                Text(statusMessage.isEmpty ? "Waiting for session details from the server…" : statusMessage)
                    .font(.subheadline)
                    .foregroundColor(.gray)
                    .multilineTextAlignment(.center)
            }

            cancelButton
        }
    }

    private var enrollView: some View {
        VStack(spacing: 24) {
            Spacer().frame(height: 32)

            Text("📱")
                .font(.system(size: 64))

            VStack(spacing: 8) {
                Text(ceremonyType == "recover" ? "Re-bind This Device?" : "Bind This Device?")
                    .font(.title2)
                    .fontWeight(.bold)
                    .foregroundColor(.white)
                Text("This phone becomes the single authorized device for the account. Any previously bound device is revoked.")
                    .font(.subheadline)
                    .foregroundColor(.gray)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
            }

            sessionDetailsCard

            if !errorMessage.isEmpty {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundColor(.red)
                    .multilineTextAlignment(.center)
            }

            HStack(spacing: 12) {
                cancelButton
                Button(action: { Task { await enrollDevice() } }) {
                    Text(isWorking ? "Binding…" : "Bind with Face ID")
                        .fontWeight(.bold)
                        .frame(maxWidth: .infinity)
                        .padding()
                        .background(isWorking ? Color.gray.opacity(0.3) : Color.green)
                        .foregroundColor(.white)
                        .cornerRadius(12)
                }
                .disabled(isWorking)
            }
        }
    }

    private var approveView: some View {
        VStack(spacing: 24) {
            Spacer().frame(height: 32)

            Text("🛡️")
                .font(.system(size: 64))

            VStack(spacing: 8) {
                Text("Approve Login?")
                    .font(.title2)
                    .fontWeight(.bold)
                    .foregroundColor(.white)
                Text("Only approve if you started this login in the browser just now.")
                    .font(.subheadline)
                    .foregroundColor(.gray)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
            }

            sessionDetailsCard

            VStack(spacing: 12) {
                Text("Select the number shown in the browser")
                    .font(.subheadline)
                    .fontWeight(.semibold)
                    .foregroundColor(.white)

                HStack(spacing: 12) {
                    ForEach(matchOptions, id: \.self) { option in
                        Button(action: { selectedMatchCode = option }) {
                            Text(option)
                                .font(.system(.title2, design: .monospaced))
                                .fontWeight(.bold)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 14)
                                .background(selectedMatchCode == option ? Color.green : Color.white.opacity(0.05))
                                .foregroundColor(.white)
                                .cornerRadius(12)
                                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.white.opacity(0.1), lineWidth: 1))
                        }
                    }
                }
            }
            .padding()
            .background(Color.white.opacity(0.02))
            .cornerRadius(16)
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(Color.white.opacity(0.08), lineWidth: 1))

            if !errorMessage.isEmpty {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundColor(.red)
                    .multilineTextAlignment(.center)
            }

            HStack(spacing: 12) {
                Button(action: {
                    log("Login approval denied by user.", type: "[Auth]")
                    reset()
                }) {
                    Text("Deny")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity)
                        .padding()
                        .background(Color.white.opacity(0.05))
                        .foregroundColor(.white)
                        .cornerRadius(12)
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.white.opacity(0.1), lineWidth: 1))
                }

                Button(action: { Task { await approveLogin() } }) {
                    Text(isWorking ? "Approving…" : "Approve with Face ID")
                        .fontWeight(.bold)
                        .frame(maxWidth: .infinity)
                        .padding()
                        .background(selectedMatchCode == nil || isWorking ? Color.gray.opacity(0.3) : Color.green)
                        .foregroundColor(.white)
                        .cornerRadius(12)
                }
                .disabled(selectedMatchCode == nil || isWorking)
            }
        }
    }

    private var sentView: some View {
        VStack(spacing: 24) {
            Spacer().frame(height: 64)

            ZStack {
                Circle()
                    .fill(Color.green)
                    .frame(width: 80, height: 80)
                Text("✓")
                    .font(.system(size: 40, weight: .bold))
                    .foregroundColor(.white)
            }

            VStack(spacing: 8) {
                Text(outcomeConfirmed ? "Complete" : "Sent")
                    .font(.title2)
                    .fontWeight(.bold)
                    .foregroundColor(.white)
                Text(statusMessage.isEmpty
                     ? "Check the browser for the result."
                     : statusMessage)
                    .font(.subheadline)
                    .foregroundColor(.gray)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
                if !errorMessage.isEmpty {
                    Text(errorMessage)
                        .font(.caption)
                        .foregroundColor(.red)
                        .multilineTextAlignment(.center)
                }
            }

            Button(action: reset) {
                Text("Done")
                    .fontWeight(.semibold)
                    .frame(width: 120)
                    .padding()
                    .background(Color.white.opacity(0.05))
                    .foregroundColor(.white)
                    .cornerRadius(12)
                    .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.white.opacity(0.1), lineWidth: 1))
            }
        }
    }

    private var sessionDetailsCard: some View {
        VStack(spacing: 12) {
            detailRow(label: "Origin:", value: sessionInfo?.origin ?? "—", valueColor: .green)
            Divider().background(Color.white.opacity(0.08))
            detailRow(label: "Account:", value: sessionInfo?.username ?? username)
            Divider().background(Color.white.opacity(0.08))
            detailRow(label: "Ceremony:", value: ceremonyType)
            Divider().background(Color.white.opacity(0.08))
            detailRow(
                label: "Requested:",
                value: sessionInfo.map {
                    DateFormatter.localizedString(from: $0.receivedAt, dateStyle: .none, timeStyle: .medium)
                } ?? "—"
            )
            Divider().background(Color.white.opacity(0.08))
            detailRow(label: "Session:", value: String(sessionId.prefix(8)) + "…", monospaced: true)
        }
        .padding()
        .background(Color.white.opacity(0.02))
        .cornerRadius(16)
        .overlay(RoundedRectangle(cornerRadius: 16).stroke(Color.white.opacity(0.08), lineWidth: 1))
    }

    private func detailRow(label: String, value: String, valueColor: Color = .white, monospaced: Bool = false) -> some View {
        HStack {
            Text(label)
                .foregroundColor(.gray)
            Spacer()
            Text(value)
                .font(monospaced ? .system(.body, design: .monospaced) : .body)
                .fontWeight(.semibold)
                .foregroundColor(valueColor)
                .multilineTextAlignment(.trailing)
        }
    }

    private var cancelButton: some View {
        Button(action: reset) {
            Text("Cancel")
                .fontWeight(.semibold)
                .frame(maxWidth: .infinity)
                .padding()
                .background(Color.white.opacity(0.05))
                .foregroundColor(.white)
                .cornerRadius(12)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(Color.white.opacity(0.1), lineWidth: 1))
        }
    }

    private var logConsoleView: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Console Log Feed")
                    .font(.caption)
                    .fontWeight(.bold)
                    .foregroundColor(.gray)
                Spacer()
                Circle()
                    .fill(Color.green)
                    .frame(width: 6, height: 6)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(logs.indices.reversed(), id: \.self) { index in
                        Text(logs[index])
                            .font(.system(size: 9, design: .monospaced))
                            .foregroundColor(.white.opacity(0.8))
                    }
                }
            }
            .frame(height: 100)
        }
        .padding()
        .background(Color.black.opacity(0.4))
        .cornerRadius(12)
    }

    // MARK: - QR token parsing & connection

    private func parseAndConnect(_ data: String) {
        guard currentScreen == .connect else { return }
        let trimmed = data.trimmingCharacters(in: .whitespacesAndNewlines)

        let tunnelURL: URL
        if trimmed.hasPrefix("{") {
            // Legacy JSON token (kept for manual testing).
            guard let dataObj = trimmed.data(using: .utf8),
                  let json = try? JSONSerialization.jsonObject(with: dataObj) as? [String: String],
                  let tunnelString = json["tunnelUrl"],
                  let url = URL(string: tunnelString) else {
                errorMessage = "Failed to parse JSON session token."
                return
            }
            sessionId = json["sessionId"] ?? ""
            psk = json["psk"] ?? ""
            username = json["username"] ?? ""
            ceremonyType = json["type"] ?? json["ceremonyType"] ?? "login"
            hostIp = url.host ?? ""
            port = url.port.map(String.init) ?? ""
            tunnelURL = url
        } else {
            // Contract token: sessionId:psk:host:port:username:ceremonyType
            let parts = trimmed.components(separatedBy: ":")
            guard parts.count >= 6 else {
                errorMessage = "Invalid token. Expected sessionId:psk:host:port:username:ceremonyType."
                return
            }
            sessionId = parts[0]
            psk = parts[1]
            hostIp = parts[2]
            port = parts[3]
            ceremonyType = parts[parts.count - 1]
            username = parts[4..<(parts.count - 1)].joined(separator: ":")
            guard ["register", "recover", "login"].contains(ceremonyType),
                  let url = URL(string: "ws://\(hostIp):\(port)/tunnel/\(sessionId)") else {
                errorMessage = "Invalid token ceremony type or server address."
                return
            }
            tunnelURL = url
        }

        guard !sessionId.isEmpty else {
            errorMessage = "Token is missing a sessionId."
            return
        }

        errorMessage = ""
        statusMessage = ""
        sessionInfo = nil
        matchOptions = []
        selectedMatchCode = nil
        outcomeConfirmed = false
        log("Connecting to \(ceremonyType) session \(String(sessionId.prefix(8)))… for \(username).", type: "[Tunnel]")
        currentScreen = .processing
        // device-type=ios always: this app must not claim to be the simulator.
        tunnelClient.connect(url: tunnelURL, deviceType: "ios")
    }

    // MARK: - Tunnel delegate

    func tunnelClientDidConnect() {
        log("WebSocket connected. Waiting for session-info…", type: "[Tunnel]")
    }

    func tunnelClientDidDisconnect() {
        log("WebSocket disconnected.", type: "[Tunnel]")
        if currentScreen != .sent && currentScreen != .connect {
            errorMessage = "Connection closed before the ceremony completed."
            currentScreen = .connect
        }
    }

    func tunnelClientDidReceiveMessage(text: String) {
        guard let data = text.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }

        switch json["event"] as? String {
        case "session-info":
            handleSessionInfo(json)
        case "peer-status":
            let browser = json["browserConnected"] as? Bool ?? false
            log("Peer status: browser \(browser ? "connected" : "not connected").", type: "[Tunnel]")
        case "device-enrolled":
            AppAttestManager.shared.confirmEnrollment(deviceId: json["deviceId"] as? String)
            outcomeConfirmed = true
            statusMessage = "This device is bound. Finish the passkey step in the browser if it is still pending."
            currentScreen = .sent
            log("Server confirmed device enrollment.", type: "[Enroll]")
        case "registration-complete":
            AppAttestManager.shared.confirmEnrollment(deviceId: json["deviceId"] as? String)
            outcomeConfirmed = true
            statusMessage = "Registration complete. Save the recovery code shown in the browser."
            currentScreen = .sent
            log("Registration complete.", type: "[Enroll]")
        case "device-approval-received":
            statusMessage = "Approval received by the server. Check the browser."
            log("Server received the device approval.", type: "[Auth]")
        case "login-complete":
            outcomeConfirmed = true
            statusMessage = "Login complete. The browser is now signed in."
            currentScreen = .sent
            log("Login complete.", type: "[Auth]")
        case "session-error":
            let code = json["errorCode"] as? String ?? "UNKNOWN"
            errorMessage = "Server error: \(code)"
            log("Session error: \(code).", type: "[Error]")
            if currentScreen == .sent {
                statusMessage = "The server rejected this ceremony."
            } else {
                tunnelClient.disconnect()
                currentScreen = .connect
            }
        default:
            if let message = json["error"] as? String {
                errorMessage = message
                log("Error: \(message)", type: "[Error]")
            }
        }
    }

    func tunnelClientDidEncounterError(error: Error) {
        log("Error: \(error.localizedDescription)", type: "[Error]")
    }

    private func handleSessionInfo(_ json: [String: Any]) {
        if let serverSessionId = json["sessionId"] as? String,
           !serverSessionId.isEmpty, serverSessionId != sessionId {
            errorMessage = "Session mismatch between QR code and server. Scan the current QR code."
            currentScreen = .connect
            tunnelClient.disconnect()
            return
        }

        let info = SessionInfo(
            ceremonyType: json["ceremonyType"] as? String ?? ceremonyType,
            username: json["username"] as? String ?? username,
            origin: json["origin"] as? String ?? "",
            matchCode: json["matchCode"] as? String,
            c1: json["c1"] as? String,
            c2: json["c2"] as? String,
            enrollmentChallenge: json["enrollmentChallenge"] as? String,
            receivedAt: Date()
        )
        sessionInfo = info
        ceremonyType = info.ceremonyType
        username = info.username
        log("Session-info: \(info.ceremonyType) for \(info.username) at \(info.origin).", type: "[Tunnel]")

        switch info.ceremonyType {
        case "login":
            guard info.c1 != nil, info.c2 != nil, let matchCode = info.matchCode else {
                errorMessage = "Login session is missing challenge data. Start again in the browser."
                currentScreen = .connect
                tunnelClient.disconnect()
                return
            }
            matchOptions = Self.makeMatchOptions(correctCode: matchCode)
            selectedMatchCode = nil
            currentScreen = .approve
        case "register", "recover":
            guard info.enrollmentChallenge != nil else {
                errorMessage = "Enrollment session is missing its challenge. Start again in the browser."
                currentScreen = .connect
                tunnelClient.disconnect()
                return
            }
            currentScreen = .enroll
        default:
            errorMessage = "Unknown ceremony type: \(info.ceremonyType)"
            currentScreen = .connect
            tunnelClient.disconnect()
        }
    }

    /// The correct 2-digit code plus two distinct decoys, shuffled. The user
    /// must pick the number shown in the browser; the selection is sent to
    /// the server, which is the authority on whether it matches.
    static func makeMatchOptions(correctCode: String) -> [String] {
        var options: Set<String> = [correctCode]
        while options.count < 3 {
            options.insert(String(format: "%02d", Int.random(in: 0...99)))
        }
        return Array(options).shuffled()
    }

    // MARK: - Enrollment (register / recover)

    private func enrollDevice() async {
        guard let info = sessionInfo, let enrollmentChallenge = info.enrollmentChallenge else { return }
        isWorking = true
        errorMessage = ""
        defer { isWorking = false }

        do {
            try await authenticateWithBiometrics(reason: "Bind this phone as the authorized device for \(info.username)")

            let devicePublicKey = try DeviceKeyManager.shared.publicKeySPKIBase64URL()
            log("Secure Enclave device key ready.", type: "[Enroll]")

            let attestation = try await AppAttestManager.shared.attestForEnrollment(
                enrollmentChallengeHex: enrollmentChallenge
            )
            log("App Attest attestation generated.", type: "[Enroll]")

            let payload: [String: Any] = [
                "v": 1,
                "event": "device-enroll",
                "sessionId": sessionId,
                "platform": "ios",
                "devicePublicKey": devicePublicKey,
                "name": UIDevice.current.name,
                "model": Self.deviceModelIdentifier(),
                "attestationType": "app-attest",
                "securityLevel": "secure-enclave",
                "attestation": [
                    "keyId": attestation.keyId,
                    "attestationObject": attestation.attestationObjectBase64
                ]
            ]
            guard tunnelClient.sendJSON(payload) else {
                throw NSError(domain: "AuthenticatorApp", code: -1,
                              userInfo: [NSLocalizedDescriptionKey: "Could not encode the enrollment message."])
            }
            statusMessage = "Binding sent. Complete the passkey step in the browser; the recovery code is shown there."
            currentScreen = .sent
            log("device-enroll sent.", type: "[Enroll]")
        } catch {
            errorMessage = error.localizedDescription
            log("Enrollment failed: \(error.localizedDescription)", type: "[Error]")
        }
    }

    // MARK: - Login approval

    private func approveLogin() async {
        guard let info = sessionInfo,
              let c1 = info.c1, let c2 = info.c2,
              let selectedMatchCode else { return }
        isWorking = true
        errorMessage = ""
        defer { isWorking = false }

        do {
            let timestamp = Int(Date().timeIntervalSince1970)
            let preimage = DeviceKeyManager.approvalPreimage(
                c1: c1, c2: c2, sessionId: sessionId,
                origin: info.origin, timestamp: timestamp
            )
            // Signing presents the Face ID prompt (biometryCurrentSet access
            // control on the Secure Enclave key).
            let (rawSignature, digest) = try DeviceKeyManager.shared.signApproval(
                preimage: preimage,
                reason: "Approve login to \(info.origin) as \(info.username)"
            )
            log("Device approval signed.", type: "[Auth]")

            let assertion = try await AppAttestManager.shared.assertion(clientDataHash: digest)
            log("App Attest assertion generated.", type: "[Auth]")

            var payload: [String: Any] = [
                "v": 1,
                "event": "device-approval",
                "sessionId": sessionId,
                "platform": "ios",
                "timestamp": timestamp,
                "matchCode": selectedMatchCode,
                "signature": DeviceKeyManager.base64URLEncode(rawSignature),
                "attestationAssertion": [
                    "assertionObject": assertion.assertionObjectBase64,
                    "clientDataHash": assertion.clientDataHashBase64URL
                ]
            ]
            if let deviceId = AppAttestManager.shared.deviceId {
                payload["deviceId"] = deviceId
            }
            guard tunnelClient.sendJSON(payload) else {
                throw NSError(domain: "AuthenticatorApp", code: -2,
                              userInfo: [NSLocalizedDescriptionKey: "Could not encode the approval message."])
            }
            statusMessage = "Approval sent. Check the browser for the login result."
            currentScreen = .sent
            log("device-approval sent.", type: "[Auth]")
        } catch {
            errorMessage = error.localizedDescription
            log("Approval failed: \(error.localizedDescription)", type: "[Error]")
        }
    }

    private func authenticateWithBiometrics(reason: String) async throws {
        let context = LAContext()
        var evaluationError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &evaluationError) else {
            throw evaluationError ?? NSError(
                domain: "AuthenticatorApp", code: -3,
                userInfo: [NSLocalizedDescriptionKey: "Face ID / Touch ID is not available or not enrolled on this phone."]
            )
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { success, error in
                if success {
                    continuation.resume()
                } else {
                    continuation.resume(throwing: error ?? NSError(
                        domain: "AuthenticatorApp", code: -4,
                        userInfo: [NSLocalizedDescriptionKey: "Biometric authentication was cancelled or failed."]
                    ))
                }
            }
        }
    }

    // MARK: - Helpers

    private static func deviceModelIdentifier() -> String {
        var systemInfo = utsname()
        uname(&systemInfo)
        let mirror = Mirror(reflecting: systemInfo.machine)
        let identifier = mirror.children.reduce(into: "") { result, element in
            if let value = element.value as? Int8, value != 0 {
                result.append(Character(UnicodeScalar(UInt8(value))))
            }
        }
        return identifier.isEmpty ? UIDevice.current.model : identifier
    }

    private func reset() {
        tunnelClient.disconnect()
        sessionId = ""
        psk = ""
        hostIp = ""
        port = ""
        username = ""
        ceremonyType = "login"
        manualToken = ""
        errorMessage = ""
        statusMessage = ""
        sessionInfo = nil
        matchOptions = []
        selectedMatchCode = nil
        outcomeConfirmed = false
        isWorking = false
        currentScreen = .connect
    }

    private func log(_ message: String, type: String = "[System]") {
        let timestamp = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        logs.append("[\(timestamp)] \(type) \(message)")
    }
}

class TunnelCoordinator: TunnelClientDelegate {
    var onConnect: (() -> Void)?
    var onDisconnect: (() -> Void)?
    var onMessage: ((String) -> Void)?
    var onError: ((Error) -> Void)?

    func tunnelClientDidConnect() { onConnect?() }
    func tunnelClientDidDisconnect() { onDisconnect?() }
    func tunnelClientDidReceiveMessage(text: String) { onMessage?(text) }
    func tunnelClientDidEncounterError(error: Error) { onError?(error) }
}
