import Ligend
import Network
import NetworkExtension

/// The protocol runs in the Go core: this class configures the tunnel
/// interface, finds its descriptor and hands it to MobileStart. Sockets
/// opened by the extension itself bypass the tunnel automatically.
class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let mtu = 1500
    private var monitor: NWPathMonitor?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let links = Store.shared.linksForConnect()
        guard !links.isEmpty else {
            completionHandler(LigendError.message("Добавьте ключ или подписку"))
            return
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let v4 = NEIPv4Settings(addresses: ["172.19.0.1"], subnetMasks: ["255.255.255.252"])
        v4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = v4
        let v6 = NEIPv6Settings(addresses: ["fdfe:dcba:9876::1"], networkPrefixLengths: [126])
        v6.includedRoutes = [NEIPv6Route.default()]
        settings.ipv6Settings = v6
        let dns = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: Self.mtu)

        setTunnelNetworkSettings(settings) { error in
            if let error {
                completionHandler(error)
                return
            }
            // MobileStart blocks while it tests the servers.
            DispatchQueue.global(qos: .userInitiated).async {
                let fd = MobileTunnelFD()
                guard fd >= 0 else {
                    completionHandler(LigendError.message("Не найден интерфейс туннеля"))
                    return
                }
                var err: NSError?
                MobileStart(links, fd, Self.mtu, &err)
                if let err {
                    completionHandler(LigendError.message(err.localizedDescription))
                    return
                }
                self.watchNetwork()
                completionHandler(nil)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        monitor?.cancel()
        monitor = nil
        MobileStop()
        completionHandler()
    }

    /// The app asks for "status" once a second.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        completionHandler?(MobileStatus().data(using: .utf8))
    }

    override func wake() {
        MobileReselect()
    }

    /// Re-test servers when the device switches between Wi-Fi and cellular.
    private func watchNetwork() {
        let m = NWPathMonitor()
        var last: NWInterface.InterfaceType?
        m.pathUpdateHandler = { path in
            guard path.status == .satisfied else { return }
            let kind = path.availableInterfaces.first?.type
            if last != nil && kind != last {
                MobileReselect()
            }
            last = kind
        }
        m.start(queue: DispatchQueue(label: "ligend.path"))
        monitor = m
    }
}
