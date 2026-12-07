import SwiftUI

@main
struct LigendApp: App {
    @StateObject private var vpn = VPNManager()
    @State private var toast: String?

    var body: some Scene {
        WindowGroup {
            ContentView(toast: $toast)
                .environmentObject(vpn)
                .preferredColorScheme(.dark)
                // ligend2://… links opened from a browser or messenger.
                .onOpenURL { url in
                    do {
                        let n = Store.shared.add(try Store.parse(url.absoluteString))
                        toast = n > 0 ? "Ключ добавлен" : "Этот ключ уже есть"
                    } catch {
                        toast = "Неверный ключ: \(error.localizedDescription)"
                    }
                }
        }
    }
}

enum Theme {
    static let bg = Color(red: 0.04, green: 0.05, blue: 0.08)
    static let card = Color(red: 0.07, green: 0.09, blue: 0.14)
    static let border = Color(red: 0.14, green: 0.19, blue: 0.27)
    static let accent = Color(red: 0.0, green: 0.9, blue: 1.0)
    static let ok = Color(red: 0.0, green: 0.9, blue: 0.46)
    static let warn = Color(red: 1.0, green: 0.84, blue: 0.0)
    static let bad = Color(red: 1.0, green: 0.23, blue: 0.19)
    static let muted = Color(red: 0.55, green: 0.6, blue: 0.69)
}

func formatBytes(_ n: Int64) -> String {
    let f = ByteCountFormatter()
    f.countStyle = .binary
    return f.string(fromByteCount: n)
}
