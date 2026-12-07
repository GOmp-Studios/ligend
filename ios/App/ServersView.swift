import Ligend
import SwiftUI

/// Add keys or a subscription, pick a server or automatic choice.
struct ServersView: View {
    @EnvironmentObject var vpn: VPNManager
    @Environment(\.dismiss) private var dismiss

    @State private var input = ""
    @State private var servers = Store.shared.servers
    @State private var selected = Store.shared.selected
    @State private var subURL = Store.shared.subURL
    @State private var pings: [String: String] = [:]
    @State private var testing = false
    @State private var loading = false
    @State private var scanning = false
    @State private var message: String?
    @State private var confirmClear = false

    var body: some View {
        NavigationStack {
            List {
                addSection
                if !subURL.isEmpty { subSection }
                serversSection
                if !servers.isEmpty {
                    Section {
                        Button("Удалить все", role: .destructive) { confirmClear = true }
                    }
                }
            }
            .scrollContentBackground(.hidden)
            .background(Theme.bg)
            .navigationTitle("Серверы")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Готово") { dismiss() } }
            }
            .sheet(isPresented: $scanning) {
                QRScannerView { code in
                    scanning = false
                    importText(code)
                }
                .ignoresSafeArea()
            }
            .alert(message ?? "", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
                Button("OK", role: .cancel) {}
            }
            .confirmationDialog("Удалить все серверы и подписку?", isPresented: $confirmClear, titleVisibility: .visible) {
                Button("Удалить", role: .destructive) {
                    Store.shared.clear()
                    reload()
                }
            }
        }
        .tint(Theme.accent)
    }

    private var addSection: some View {
        Section {
            TextField("ligend2://… или https://… (подписка)", text: $input, axis: .vertical)
                .font(.system(.footnote, design: .monospaced))
                .lineLimit(2...5)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            HStack {
                Button {
                    if let s = UIPasteboard.general.string, !s.isEmpty { importText(s) } else { message = "Буфер обмена пуст" }
                } label: { Label("Вставить", systemImage: "doc.on.clipboard") }
                    .buttonStyle(.bordered)
                Button { scanning = true } label: { Label("QR", systemImage: "qrcode.viewfinder") }
                    .buttonStyle(.bordered)
                Spacer()
                Button("Добавить") { importText(input) }
                    .buttonStyle(.borderedProminent)
                    .disabled(input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        } header: {
            Text("Добавить ключ или подписку")
        }
    }

    private var subSection: some View {
        Section("Подписка") {
            HStack {
                Text(subURL).font(.caption).foregroundStyle(Theme.muted).lineLimit(1).truncationMode(.middle)
                Spacer()
                if loading {
                    ProgressView()
                } else {
                    Button("Обновить") { updateSubscription(subURL) }
                }
            }
        }
    }

    private var serversSection: some View {
        Section {
            if servers.isEmpty {
                Text("Серверов пока нет. Вставьте ключ, который выдал администратор.")
                    .foregroundStyle(Theme.muted)
            } else {
                row(index: -1, title: "Авто", subtitle: "Лучший из \(servers.count) · переключается сам")
                ForEach(Array(servers.enumerated()), id: \.element.id) { i, s in
                    let mode = s.mode == "split" ? "через CDN" : s.mode
                    let ping = pings[s.name + "|" + s.addr].map { " · \($0)" } ?? ""
                    row(index: i, title: s.name, subtitle: "\(s.addr) · \(mode)\(ping)")
                }
                .onDelete { idx in
                    idx.sorted(by: >).forEach { Store.shared.remove(at: $0) }
                    reload()
                }
            }
        } header: {
            HStack {
                Text("Серверы")
                Spacer()
                if !servers.isEmpty {
                    Button(testing ? "Проверяю…" : "Проверить") { test() }
                        .disabled(testing)
                        .textCase(nil)
                }
            }
        } footer: {
            Text("«Авто» выбирает самый быстрый рабочий сервер и сам переключается, если его заблокируют.")
        }
    }

    private func row(index: Int, title: String, subtitle: String) -> some View {
        Button {
            selected = index
            Store.shared.selected = index
            if vpn.status == .connected { message = "Переподключитесь, чтобы применить" }
        } label: {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).foregroundStyle(.white)
                    Text(subtitle).font(.caption).foregroundStyle(Theme.muted)
                }
                Spacer()
                if selected == index || (index == -1 && !servers.indices.contains(selected)) {
                    Image(systemName: "checkmark").foregroundStyle(Theme.accent)
                }
            }
        }
    }

    private func reload() {
        servers = Store.shared.servers
        selected = Store.shared.selected
        subURL = Store.shared.subURL
    }

    private func importText(_ raw: String) {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("https://") || text.hasPrefix("http://") {
            updateSubscription(text)
            return
        }
        do {
            let n = Store.shared.add(try Store.parse(text))
            message = n > 0 ? "Добавлено серверов: \(n)" : "Эти ключи уже есть"
            input = ""
            reload()
        } catch {
            message = "Не похоже на ключ Ligend: \(error.localizedDescription)"
        }
    }

    private func updateSubscription(_ url: String) {
        loading = true
        Task {
            // Network work off the main thread; result is (links, error).
            let (links, failure) = await Task.detached { () -> (String, String?) in
                var err: NSError?
                let links = MobileFetchSubscription(url, &err)
                return (links, err?.localizedDescription)
            }.value
            loading = false
            if let failure {
                message = "Ошибка подписки: \(failure)"
                return
            }
            Store.shared.setSubscription(url: url, links: links)
            input = ""
            message = "Подписка обновлена"
            reload()
        }
    }

    private func test() {
        let links = Store.shared.links
        guard !links.isEmpty else { return }
        testing = true
        Task {
            let json = await Task.detached { MobileTest(links) }.value
            var best: [String: Int64] = [:]
            if let data = json.data(using: .utf8),
               let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
                for o in arr where o["error"] == nil {
                    let key = "\(o["name"] as? String ?? "")|\(o["addr"] as? String ?? "")"
                    let rtt = (o["rtt_ms"] as? NSNumber)?.int64Value ?? 0
                    if rtt < best[key, default: .max] { best[key] = rtt }
                }
            }
            var result: [String: String] = [:]
            for s in servers {
                let k = s.name + "|" + s.addr
                result[k] = best[k].map { "\($0) мс" } ?? "недоступен"
            }
            pings = result
            testing = false
        }
    }
}
