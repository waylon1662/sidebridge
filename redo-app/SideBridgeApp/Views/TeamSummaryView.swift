import SwiftUI

/// 「团队汇总」：一页看清签名团队与名额。
///
/// 数据全来自服务器总览（overview，设备令牌可读），不另查苹果：
/// - 团队名称/ID/主账号：accounts（Apple ID 已脱敏）；
/// - 证书数/上限：overview 的 certCount/certLimit，是服务器
///   缓存的真值（小助手查苹果后回填），没缓存如实写未知；
/// - AppID 用量：appIdUsage，estimated 时标明是估算；
/// - 设备/应用/到期：devices/apps 现算，不编数字。
/// 证书删除等管理动作仍在小助手里，这里只汇总不操作。
struct TeamSummaryView: View {
    @EnvironmentObject private var state: AppState

    private var status: ServerStatus? { state.status }
    private var accounts: [AccountItem] { status?.accounts ?? [] }
    private var primaryAccount: AccountItem? {
        accounts.first { $0.isPrimary == true } ?? accounts.first
    }

    var body: some View {
        Group {
            if status == nil && state.isLoading {
                VStack(spacing: 12) {
                    ProgressView()
                    Text("正在获取团队信息…")
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if accounts.isEmpty {
                emptyState
            } else {
                summaryList
            }
        }
        .navigationTitle("团队汇总")
        .navigationBarTitleDisplayMode(.inline)
        .task {
            if status == nil { await state.loadOverview() }
        }
    }

    private var emptyState: some View {
        VStack(spacing: 12) {
            Image(systemName: "person.2")
                .font(.system(size: 44))
                .foregroundStyle(.secondary)
            Text("还没有团队信息")
                .font(.headline)
            Text("服务器上还没登录 Apple ID，或还没获取到总览。先在小助手里登录 Apple ID，再下拉刷新。")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button {
                Task { await state.loadOverview() }
            } label: {
                Label("重新获取", systemImage: "arrow.clockwise")
            }
            .disabled(state.isLoading)
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var summaryList: some View {
        List {
            teamSection
            quotaSection
            deviceAppSection
            if accounts.count > 1 {
                accountsSection
            }
        }
        .refreshable {
            await state.loadOverview()
        }
    }

    // MARK: - 团队

    private var teamSection: some View {
        Section("团队") {
            LabeledContent("团队名称", value: teamNameText)
            if let teamId = primaryAccount?.teamId, !teamId.isEmpty {
                LabeledContent("团队 ID", value: teamId)
            }
            LabeledContent("类型", value: teamTypeText)
            if let appleId = primaryAccount?.appleId, !appleId.isEmpty {
                LabeledContent("主账号", value: appleId)
            }
            LabeledContent("账号数", value: "\(accounts.count) 个")
            if primaryAccount?.sessionMissing == true {
                Label("主账号登录会话已丢失，请在小助手里重新登录 Apple ID。",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.red)
                    .font(.subheadline)
            }
        }
    }

    private var teamNameText: String {
        if let name = primaryAccount?.teamName, !name.isEmpty { return name }
        return "未知（服务器还没同步到团队名）"
    }

    /// 类型只在证据够时下结论：证书上限 2 或 AppID 上限不超过
    /// 免费线（10）是免费个人团队；AppID 上限已知且更大是付费；
    /// 其余如实写未知，不猜。
    private var teamTypeText: String {
        let usage = status?.appIdUsage
        if status?.certLimit == 2
            || (usage?.maxKnown == true && (usage?.max ?? 0) > 0
                && (usage?.max ?? 0) <= (usage?.freeLimit ?? 10)) {
            return "免费个人团队"
        }
        if usage?.maxKnown == true, (usage?.max ?? 0) > (usage?.freeLimit ?? 10) {
            return "付费团队"
        }
        return "未知"
    }

    // MARK: - 名额

    private var quotaSection: some View {
        Section {
            quotaRow(
                title: "证书",
                used: status?.certCount,
                limit: status?.certLimit,
                unknownText: "未知（小助手打开一次后会同步真值）"
            )
            appIdRow
            LabeledContent(
                "自动续签",
                value: "\(state.apps.filter { $0.refreshEnabled }.count)"
                    + " / \(state.apps.count) 个应用已开启"
            )
        } header: {
            Text("名额")
        } footer: {
            Text("证书数是服务器缓存的真值，小助手查过苹果后回填；删证书在小助手里操作。AppID 是 7 天内最多能签的不同应用数。")
        }
    }

    @ViewBuilder
    private func quotaRow(
        title: String, used: Int?, limit: Int?, unknownText: String
    ) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title)
                Spacer()
                if let used {
                    Text(limit.map { "\(used) / \($0)" } ?? "\(used)（上限未知）")
                        .foregroundStyle(.secondary)
                } else {
                    Text(unknownText)
                        .foregroundStyle(.secondary)
                        .font(.subheadline)
                }
            }
            if let used, let limit, limit > 0 {
                ProgressView(value: min(max(Double(used) / Double(limit), 0), 1))
                    .tint(used >= limit ? .red : .accentColor)
                if used >= limit {
                    Text("已用满，删掉不用的才能腾出名额。")
                        .font(.subheadline)
                        .foregroundStyle(.red)
                }
            }
        }
    }

    @ViewBuilder
    private var appIdRow: some View {
        if let usage = status?.appIdUsage {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("AppID")
                    Spacer()
                    Text(usage.maxKnown
                        ? "\(usage.used) / \(usage.max)（剩余 \(usage.available)）"
                        : "\(usage.used)（上限未知）")
                        .foregroundStyle(.secondary)
                }
                if usage.maxKnown, usage.max > 0 {
                    ProgressView(
                        value: min(max(Double(usage.used) / Double(usage.max), 0), 1))
                        .tint(usage.warning ? .red : .accentColor)
                }
                if usage.estimated {
                    Text("按服务器已记录应用估算，还没从苹果查到真值。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                } else if usage.stale {
                    Text("上次查询已过期，下拉刷新后更新。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                if usage.warning, let message = usage.message, !message.isEmpty {
                    Text(message)
                        .font(.subheadline)
                        .foregroundStyle(.red)
                }
            }
        } else {
            HStack {
                Text("AppID")
                Spacer()
                Text("未知")
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - 设备与应用

    private var deviceAppSection: some View {
        Section("设备与应用") {
            LabeledContent("设备", value: "\(state.devices.count) 台")
            LabeledContent("应用", value: "\(state.apps.count) 个")
            LabeledContent("即将到期", value: "\(expiringSoonCount) 个")
            LabeledContent("已到期", value: "\(expiredCount) 个")
                .foregroundStyle(expiredCount > 0 ? .red : .primary)
            if let next = nextExpiry {
                LabeledContent(
                    "最近到期",
                    value: "\(next.app.displayName) · "
                        + next.date.formatted(date: .abbreviated, time: .shortened)
                )
            }
        }
    }

    private var expiredCount: Int {
        state.apps.filter { $0.isExpired }.count
    }

    /// 3 天内到期且还没过期的（与续签窗口同口径的粗略提醒）。
    private var expiringSoonCount: Int {
        state.apps.filter { app in
            guard !app.isExpired, let date = app.expiresDate else { return false }
            return date.timeIntervalSinceNow <= 3 * 24 * 3600
        }.count
    }

    private var nextExpiry: (app: AppItem, date: Date)? {
        state.apps
            .compactMap { app in app.expiresDate.map { (app: app, date: $0) } }
            .filter { $0.date > Date() }
            .min { $0.date < $1.date }
    }

    // MARK: - 全部账号

    private var accountsSection: some View {
        Section("全部账号") {
            ForEach(accounts) { account in
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(account.appleId ?? "未命名账号")
                        if account.isPrimary == true {
                            Text("主账号")
                                .font(.caption.weight(.medium))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if let count = account.appCount {
                            Text("\(count) 个应用")
                                .foregroundStyle(.secondary)
                        }
                    }
                    if let teamName = account.teamName, !teamName.isEmpty {
                        Text(teamName)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        }
    }
}
