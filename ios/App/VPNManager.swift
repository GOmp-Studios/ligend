import Foundation
import NetworkExtension

/// Installs the VPN profile, starts/stops the tunnel and polls its status.
@MainActor
final class VPNManager: ObservableObject {
    struct Stats {
        var server = ""
        var addr = ""
        var mode = ""
        var rttMs: Int64 = 0
        var up: Int64 = 0
        var down: Int64 = 0
        var since: Date?
    }

    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var stats = Stats()
    @Published var error: String?

    private var manager: NETunnelProviderManager?
    private var timer: Timer?
    private var observer: NSObjectProtocol?

    init() {
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.statusChanged() }
        }
        Task { await load() }
    }

    var isActive: Bool { status == .connected || status == .connecting || status == .reasserting }

    private func load() async {
        let all = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        manager = all.first
        statusChanged()
    }

    /// Creates or refreshes the system VPN profile for our extension.
    private func prepare() async throws -> NETunnelProviderManager {
        let m = manager ?? NETunnelProviderManager()
        let proto = (m.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
        proto.serverAddress = "Ligend"
        proto.disconnectOnSleep = false
        m.protocolConfiguration = proto
        m.localizedDescription = "Ligend"
        m.isEnabled = true
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
        manager = m
        return m
    }

    func connect() async {
        error = nil
        guard !Store.shared.servers.isEmpty else {
            error = "Добавьте ключ или подписку"
            return
        }
        do {
            let m = try await prepare()
            try m.connection.startVPNTunnel()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
    }

    private func statusChanged() {
        status = manager?.connection.status ?? .invalid
        if status == .connected {
            startPolling()
        } else {
            stopPolling()
            if status == .disconnected { stats = Stats() }
        }
        if status == .disconnected, let conn = manager?.connection {
            conn.fetchLastDisconnectError { [weak self] err in
                guard let err else { return }
                Task { @MainActor in self?.error = err.localizedDescription }
            }
        }
    }

    private func startPolling() {
        guard timer == nil else { return }
        poll()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.poll() }
        }
    }

    private func stopPolling() {
        timer?.invalidate()
        timer = nil
    }

    private func poll() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        try? session.sendProviderMessage(Data("status".utf8)) { [weak self] data in
            guard let data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return }
            Task { @MainActor in
                guard let self else { return }
                var s = Stats()
                s.server = obj["server"] as? String ?? ""
                s.addr = obj["addr"] as? String ?? ""
                s.mode = obj["mode"] as? String ?? ""
                s.rttMs = (obj["rtt_ms"] as? NSNumber)?.int64Value ?? 0
                s.up = (obj["up"] as? NSNumber)?.int64Value ?? 0
                s.down = (obj["down"] as? NSNumber)?.int64Value ?? 0
                if let since = (obj["since"] as? NSNumber)?.doubleValue {
                    s.since = Date(timeIntervalSince1970: since)
                }
                self.stats = s
            }
        }
    }
}
