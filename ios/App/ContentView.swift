import NetworkExtension
import SwiftUI

struct ContentView: View {
    @EnvironmentObject var vpn: VPNManager
    @Binding var toast: String?
    @State private var showServers = false
    @State private var refresh = 0

    var body: some View {
        NavigationStack {
            ZStack {
                Theme.bg.ignoresSafeArea()
                VStack(spacing: 24) {
                    statusHeader
                    Spacer()
                    powerButton
                    Text(hint).font(.footnote).foregroundStyle(Theme.muted)
                    Spacer()
                    serverCard
                    statsRow
                }
                .padding(20)
            }
            .navigationTitle("Ligend")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button { showServers = true } label: { Image(systemName: "server.rack") }
                }
            }
            .sheet(isPresented: $showServers, onDismiss: { refresh += 1 }) {
                ServersView().environmentObject(vpn)
            }
            .overlay(alignment: .bottom) { toastView }
        }
        .tint(Theme.accent)
    }

    private var statusColor: Color {
        switch vpn.status {
        case .connected: return Theme.ok
        case .connecting, .reasserting, .disconnecting: return Theme.warn
        default: return vpn.error == nil ? Theme.muted : Theme.bad
        }
    }

    private var statusText: String {
        switch vpn.status {
        case .connected: return "Защита активна"
        case .connecting: return "Подключение…"
        case .reasserting: return "Переподключение…"
        case .disconnecting: return "Отключение…"
        default: return vpn.error == nil ? "Защита отключена" : "Ошибка"
        }
    }

    private var hint: String {
        switch vpn.status {
        case .connected: return "Защищено протоколом Ligend"
        case .connecting: return "Ищу самый быстрый рабочий сервер…"
        default: return "Нажмите, чтобы подключиться"
        }
    }

    private var statusHeader: some View {
        HStack(spacing: 8) {
            Circle().fill(statusColor).frame(width: 10, height: 10)
            Text(statusText).font(.headline)
            Spacer()
        }
    }

    private var powerButton: some View {
        Button {
            Task {
                if vpn.isActive { vpn.disconnect() } else { await vpn.connect() }
            }
        } label: {
            ZStack {
                Circle()
                    .fill(statusColor.opacity(vpn.status == .connected ? 0.18 : 0.08))
                    .frame(width: 220, height: 220)
                Circle()
                    .stroke(statusColor, lineWidth: 3)
                    .frame(width: 168, height: 168)
                Image(systemName: "power")
                    .font(.system(size: 56, weight: .semibold))
                    .foregroundStyle(statusColor)
            }
        }
        .buttonStyle(.plain)
        .accessibilityLabel(vpn.isActive ? "Отключить" : "Подключить")
    }

    private var serverCard: some View {
        let servers = Store.shared.servers
        let sel = Store.shared.selected
        let title: String
        let subtitle: String
        if vpn.status == .connected, !vpn.stats.server.isEmpty {
            title = vpn.stats.server
            subtitle = vpn.stats.mode == "split" ? "\(vpn.stats.addr) · через CDN" : vpn.stats.addr
        } else if let err = vpn.error, vpn.status != .connecting {
            title = "Ошибка"
            subtitle = err
        } else if servers.isEmpty {
            title = "Нет серверов"
            subtitle = "Добавьте ключ: значок справа вверху"
        } else if servers.indices.contains(sel) {
            title = servers[sel].name
            subtitle = servers[sel].addr
        } else {
            title = "Авто"
            subtitle = "Лучший из \(servers.count)"
        }
        return Button { showServers = true } label: {
            HStack {
                Image(systemName: "shield.lefthalf.filled").font(.title2).foregroundStyle(Theme.accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.headline).foregroundStyle(.white)
                    Text(subtitle).font(.caption).foregroundStyle(Theme.muted).lineLimit(2)
                }
                Spacer()
                if vpn.status == .connected, vpn.stats.rttMs > 0 {
                    Text("\(vpn.stats.rttMs) мс").font(.subheadline.monospacedDigit())
                        .foregroundStyle(vpn.stats.rttMs < 80 ? Theme.ok : vpn.stats.rttMs < 200 ? Theme.warn : Theme.bad)
                }
                Image(systemName: "chevron.right").foregroundStyle(Theme.muted)
            }
            .padding(16)
            .background(Theme.card, in: RoundedRectangle(cornerRadius: 20))
            .overlay(RoundedRectangle(cornerRadius: 20).stroke(Theme.border))
        }
        .buttonStyle(.plain)
        .id(refresh)
    }

    private var statsRow: some View {
        TimelineView(.periodic(from: .now, by: 1)) { ctx in
            HStack {
                stat("arrow.down", "Скачано", formatBytes(vpn.stats.down))
                stat("arrow.up", "Отдано", formatBytes(vpn.stats.up))
                stat("clock", "Время", duration(now: ctx.date))
            }
        }
    }

    private func duration(now: Date) -> String {
        guard vpn.status == .connected, let since = vpn.stats.since else { return "00:00:00" }
        let s = max(0, Int(now.timeIntervalSince(since)))
        return String(format: "%02d:%02d:%02d", s / 3600, s % 3600 / 60, s % 60)
    }

    private func stat(_ icon: String, _ label: String, _ value: String) -> some View {
        VStack(spacing: 4) {
            Image(systemName: icon).foregroundStyle(Theme.accent)
            Text(value).font(.subheadline.monospacedDigit()).foregroundStyle(.white)
            Text(label).font(.caption2).foregroundStyle(Theme.muted)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 12)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: 16))
    }

    @ViewBuilder private var toastView: some View {
        if let t = toast {
            Text(t)
                .font(.subheadline)
                .padding(.horizontal, 16).padding(.vertical, 10)
                .background(.ultraThinMaterial, in: Capsule())
                .padding(.bottom, 24)
                .task {
                    try? await Task.sleep(nanoseconds: 2_500_000_000)
                    toast = nil
                }
        }
    }
}
