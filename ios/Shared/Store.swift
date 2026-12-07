import Foundation
import Ligend

/// One server parsed from a ligend2:// link.
struct Server: Identifiable, Hashable {
    var id: String { link }
    let name: String
    let addr: String
    let mode: String
    let link: String
}

enum LigendError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        if case .message(let m) = self { return m }
        return nil
    }
}

/// Keys and subscription, shared by the app and the tunnel extension
/// through the App Group. `selected` is a server index or -1 for auto.
final class Store {
    static let shared = Store()

    private let defaults: UserDefaults

    private init() {
        let group = Bundle.main.object(forInfoDictionaryKey: "LigendAppGroup") as? String ?? ""
        defaults = UserDefaults(suiteName: group) ?? .standard
    }

    var links: String {
        get { defaults.string(forKey: "links") ?? "" }
        set { defaults.set(newValue, forKey: "links") }
    }

    var subURL: String {
        get { defaults.string(forKey: "sub_url") ?? "" }
        set { defaults.set(newValue, forKey: "sub_url") }
    }

    var selected: Int {
        get { defaults.object(forKey: "selected") as? Int ?? -1 }
        set { defaults.set(newValue, forKey: "selected") }
    }

    /// Parses links or a subscription body with the Go core.
    static func parse(_ text: String) throws -> [Server] {
        var err: NSError?
        let json = MobileParseLinks(text, &err)
        if let err { throw LigendError.message(err.localizedDescription) }
        guard let data = json.data(using: .utf8),
              let arr = try JSONSerialization.jsonObject(with: data) as? [[String: String]] else {
            return []
        }
        return arr.map {
            Server(name: $0["name"] ?? "", addr: $0["addr"] ?? "", mode: $0["mode"] ?? "", link: $0["link"] ?? "")
        }
    }

    var servers: [Server] {
        links.isEmpty ? [] : ((try? Store.parse(links)) ?? [])
    }

    /// Adds servers, skipping duplicates. Returns how many were new.
    @discardableResult
    func add(_ new: [Server]) -> Int {
        var cur = servers.map(\.link)
        let fresh = new.map(\.link).filter { !cur.contains($0) }
        cur += fresh
        links = cur.joined(separator: "\n")
        return fresh.count
    }

    func setSubscription(url: String, links: String) {
        subURL = url
        self.links = links
        selected = -1
    }

    func remove(at index: Int) {
        var cur = servers
        guard cur.indices.contains(index) else { return }
        cur.remove(at: index)
        links = cur.map(\.link).joined(separator: "\n")
        if selected == index { selected = -1 } else if selected > index { selected -= 1 }
    }

    func clear() {
        links = ""
        subURL = ""
        selected = -1
    }

    /// What the tunnel connects with: the chosen server or all of them.
    func linksForConnect() -> String {
        let all = servers
        if all.indices.contains(selected) { return all[selected].link }
        return all.map(\.link).joined(separator: "\n")
    }
}
