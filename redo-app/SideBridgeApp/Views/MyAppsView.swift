import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// 「我的应用」：一键续全部、应用卡片（到期倒计时）、单续、自动续开关、装 IPA 入口。
///
/// 契约（与 Core 对齐，服务端字段为准）：
/// - `AppState.apps: [AppItem]`、`isLoading: Bool`；
/// - 方法：`refreshAll()` 一键续全部、`refreshApp(_ app: AppItem)` 单续、
///   `toggleAuto(_ app: AppItem)` 切换该应用的自动续开关、`loadOverview()` 下拉刷新、
///   `checkChannels()` 检测直连/回环通道、`lastJob(for:)` 上次任务结果；
/// - `AppItem` 字段：`id`、`displayName`、`bundleId: String?`、`version: String?`、
///   `expiresDate: Date?`（无原文时按 remainingSecs 推导）、`remainingSecs: Int?`、
///   `remainingText`、`isExpired`、`refreshEnabled: Bool`、`iconURL: String?`、
///   `lastRefreshedDate: Date?`。
///
/// 装 IPA：入口走系统文件选择器，选好后进确认页（文件名/大小/目标设备），
/// 点「开始安装」调 Core 的 `installIPA(fileURL:device:)` 上传入队，
/// 上传进度看 `isUploadingIPA` / `uploadProgress`；入队成功关确认页、
/// 提示走 noticeMessage 浮条，最终成败在「队列」里看，不假装已装好。
struct MyAppsView: View {
    @EnvironmentObject private var state: AppState

    /// 是否打开系统文件选择器选 IPA。
    @State private var showingIPAImporter = false
    /// 已选好、等确认的 IPA；非 nil 时弹确认页。
    @State private var pendingIPA: PendingIPA?
    /// 续签状态卡默认折叠，点标题展开/收起。
    @State private var renewalStatusExpanded = false
    @State private var showingLinkDownload = false
    @State private var linkText = ""

    /// 两天内到期（含已到期）的应用数，用于顶部提醒。
    /// 优先用服务端给的剩余秒数，没有再用到期时间算。
    private var expiringSoonCount: Int {
        state.apps.filter { app in
            if let remainingSecs = app.remainingSecs {
                return remainingSecs <= 2 * 24 * 3600
            }
            guard let expiresDate = app.expiresDate else { return false }
            return expiresDate.timeIntervalSinceNow <= 2 * 24 * 3600
        }.count
    }

    var body: some View {
        NavigationStack {
            Group {
                if state.apps.isEmpty {
                    emptyState
                } else {
                    appList
                }
            }
            .navigationTitle("我的应用")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Menu {
                        Button {
                            showingIPAImporter = true
                        } label: {
                            Label("导入安装包", systemImage: "folder")
                        }
                        Button {
                            showingLinkDownload = true
                        } label: {
                            Label("链接下载", systemImage: "link")
                        }
                    } label: {
                        Label("添加", systemImage: "plus")
                    }
                    .disabled(state.isLoading)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    // 右上角只刷新列表，绝不触发续签防误触。
                    Button {
                        Task { await state.loadOverview() }
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                    }
                    .disabled(state.isLoading)
                }
            }
            .fileImporter(
                isPresented: $showingIPAImporter,
                allowedContentTypes: Self.ipaContentTypes,
                allowsMultipleSelection: false
            ) { result in
                handleIPAImport(result)
            }
            .alert("链接下载", isPresented: $showingLinkDownload) {
                TextField("粘贴安装包链接", text: $linkText)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Button("下载", action: downloadFromLink)
                Button("取消", role: .cancel) {}
            } message: {
                Text("下载完成后会进入安装确认。")
            }
            .sheet(item: $pendingIPA) { pending in
                InstallIPAConfirmSheet(pending: pending) {
                    // 重新选择：先关确认页，等它收起后再打开文件选择器，
                    // 否则两个弹窗抢着弹、选择器可能打不开。
                    pendingIPA = nil
                    Task {
                        try? await Task.sleep(for: .milliseconds(400))
                        showingIPAImporter = true
                    }
                }
                .environmentObject(state)
            }
        }
    }

    // MARK: - 装 IPA（文件选择器）

    /// IPA 的类型标识：系统认的 UTI 加上按扩展名推导的，两个都给，
    /// 免得某些来源的 .ipa 文件在选择器里被置灰选不了。
    private static var ipaContentTypes: [UTType] {
        var types: [UTType] = []
        if let ipa = UTType("com.apple.itunes.ipa") {
            types.append(ipa)
        }
        if let byExtension = UTType(filenameExtension: "ipa") {
            types.append(byExtension)
        }
        return types.isEmpty ? [.data] : types
    }

    private func downloadFromLink() {
        let text = linkText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: text),
              url.scheme == "http" || url.scheme == "https" else {
            state.errorMessage = "链接不对，请粘贴完整的下载链接。"
            return
        }
        linkText = ""
        Task {
            do {
                state.noticeMessage = "正在下载安装包…"
                let (tempURL, _) = try await URLSession.shared.download(from: url)
                let dest = FileManager.default.temporaryDirectory
                    .appendingPathComponent(UUID().uuidString + ".ipa")
                try FileManager.default.moveItem(at: tempURL, to: dest)
                pendingIPA = PendingIPA(url: dest, fileSize: Self.fileSize(of: dest))
            } catch {
                state.errorMessage = "下载失败：\(error.localizedDescription)"
            }
        }
    }

    private func handleIPAImport(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard let url = urls.first else { return }
            guard url.pathExtension.lowercased() == "ipa" else {
                state.errorMessage = "选的不是 IPA 文件，请重新选择后缀为 .ipa 的安装包。"
                return
            }
            pendingIPA = PendingIPA(url: url, fileSize: Self.fileSize(of: url))
        case .failure(let error):
            // 用户主动取消不报错；其余失败如实提示。
            let nsError = error as NSError
            guard !(nsError.domain == NSCocoaErrorDomain
                && nsError.code == NSUserCancelledError) else { return }
            state.errorMessage = "打开文件失败：\(error.localizedDescription)"
        }
    }

    /// 读文件大小（安全作用域内读，读完即释放；不复制文件进沙盒）。
    private static func fileSize(of url: URL) -> Int64? {
        let accessing = url.startAccessingSecurityScopedResource()
        defer {
            if accessing {
                url.stopAccessingSecurityScopedResource()
            }
        }
        guard let values = try? url.resourceValues(forKeys: [.fileSizeKey]) else {
            return nil
        }
        return values.fileSize.map(Int64.init)
    }

    private var emptyState: some View {
        ScrollView {
            VStack(spacing: 12) {
                // 没应用也显示续签状态卡：通道可用性先能检测，
                // 装 IPA 前就知道直连/回环哪条通。
                renewalStatusCard

                Image(systemName: "app.dashed")
                    .font(.system(size: 44))
                    .foregroundStyle(.secondary)
                Text("还没有应用")
                    .font(.headline)
                Text("在小助手里添加设备并安装应用后，这里会显示应用和到期时间。也可以直接选一个 IPA 安装包。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button {
                    Task { await state.loadOverview() }
                } label: {
                    Label("重新加载", systemImage: "arrow.clockwise")
                }
                .disabled(state.isLoading)
            }
            .padding()
        }
        .refreshable {
            await state.loadOverview()
        }
    }

    private var appList: some View {
        ScrollView {
            LazyVStack(spacing: 12) {
                renewalStatusCard

                summaryHeader

                if state.hasActiveRenewals {
                    renewalBanner
                }

                Button {
                    Task { await state.refreshAll() }
                } label: {
                    if state.isRenewingAll || state.hasActiveRenewals {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("续签中…")
                        }
                        .frame(maxWidth: .infinity)
                    } else {
                        Label("一键续全部", systemImage: "arrow.triangle.2.circlepath")
                            .frame(maxWidth: .infinity)
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(state.isLoading || state.isRenewingAll || state.hasActiveRenewals)


                ForEach(state.apps) { app in
                    AppCardView(app: app)
                }
            }
            .padding()
        }
        .refreshable {
            await state.loadOverview()
        }
    }

    // MARK: - 续签状态卡

    /// 最近到期的应用（按到期时间最早；到期时间由 remainingSecs 推导）。
    private var nearestExpiringApp: AppItem? {
        state.apps
            .compactMap { app in app.expiresDate.map { (app: app, date: $0) } }
            .min { $0.date < $1.date }?
            .app
    }

    /// 顶部续签状态卡：最近到期、自动续签开关数、上次结果、
    /// 当前通道与直连/回环可用性。没检测过如实显示未检测，
    /// 默认折叠点开看，通道检测在设置页。
    private var renewalStatusCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button {
                withAnimation(.easeInOut(duration: 0.2)) {
                    renewalStatusExpanded.toggle()
                }
            } label: {
                HStack {
                    Label("续签状态", systemImage: "arrow.triangle.2.circlepath.circle")
                        .font(.headline)
                    Spacer()
                    if let app = nearestExpiringApp {
                        Text(app.remainingText)
                            .font(.subheadline)
                            .foregroundStyle(app.isExpired ? .red : .secondary)
                    }
                    Image(systemName: renewalStatusExpanded ? "chevron.up" : "chevron.down")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if renewalStatusExpanded {

            if let app = nearestExpiringApp, let expiresDate = app.expiresDate {
                statusRow(
                    "最近到期",
                    "\(app.displayName) · \(app.remainingText) · 到期 \(expiresDate.formatted(date: .abbreviated, time: .shortened))",
                    color: app.isExpired ? .red : nil
                )
            } else {
                statusRow("最近到期", state.apps.isEmpty ? "暂无应用" : "到期时间未知")
            }

            statusRow(
                "自动续签",
                "开 \(state.apps.filter(\.refreshEnabled).count) / 共 \(state.apps.count) 个"
            )

            if let job = state.lastFinishedJob {
                let date = job.updatedAt ?? job.createdAt
                statusRow(
                    "上次结果",
                    "\(job.title) · \(job.statusText)"
                        + (date.map { " · \($0.formatted(date: .abbreviated, time: .shortened))" } ?? ""),
                    color: job.isFailed ? .red : nil
                )
                if job.isFailed, !job.detail.isEmpty {
                    Text("失败原因：\(job.detail)")
                        .font(.caption)
                        .foregroundStyle(.red)
                }
            } else {
                statusRow("上次结果", "暂无")
            }

            Divider()

            statusRow("当前通道", state.currentChannelText)
            statusRow(
                "直连",
                state.directAvailabilityText,
                color: availabilityColor(state.directAvailable)
            )
            statusRow(
                "回环",
                state.loopbackAvailable == true
                    ? "可用（真检测通过）"
                    : state.loopbackAvailabilityText,
                color: availabilityColor(state.loopbackAvailable)
            )

            if let lastChannelCheck = state.lastChannelCheck {
                Text("通道检测于 \(lastChannelCheck.formatted(date: .omitted, time: .standard))，回环已真检测到设备。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            }
        }
        .padding()
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
    }

    private func statusRow(_ label: String, _ value: String, color: Color? = nil) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .frame(width: 88, alignment: .leading)
            Text(value)
                .font(.subheadline)
                .foregroundStyle(color ?? .primary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func availabilityColor(_ available: Bool?) -> Color? {
        switch available {
        case .some(true): return .green
        case .some(false): return .red
        case .none: return .secondary
        }
    }

    /// 续签总进度条（像 SideStore：阶段 + 百分比 + 进度条，
    /// 不是只转圈）；单个应用的进度在各自卡片上。
    private var renewalBanner: some View {
        let active = state.renewalProgress.values.filter { $0.isActive }
        let average = active.isEmpty
            ? 0
            : active.map(\.progress).reduce(0, +) / Double(active.count)
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label("正在续签 \(active.count) 个应用", systemImage: "arrow.triangle.2.circlepath")
                    .font(.subheadline.weight(.medium))
                Spacer()
                Text("\(Int(average * 100))%")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
            ProgressView(value: min(max(average, 0), 1))
            if let stage = active.first?.stageText {
                Text(stage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding()
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
    }

    private var summaryHeader: some View {
        HStack {
            Text("共 \(state.apps.count) 个应用")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer()
            if expiringSoonCount > 0 {
                Label("\(expiringSoonCount) 个即将到期", systemImage: "exclamationmark.triangle.fill")
                    .font(.subheadline)
                    .foregroundStyle(.orange)
            }
        }
    }
}

/// 单个应用卡片：图标、名称、版本、到期倒计时、自动续开关、单续按钮。
private struct AppCardView: View {
    @EnvironmentObject private var state: AppState
    let app: AppItem

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                appIcon

                VStack(alignment: .leading, spacing: 2) {
                    Text(app.displayName)
                        .font(.headline)
                        .lineLimit(1)
                    if let bundleId = app.bundleId, !bundleId.isEmpty {
                        Text(bundleId)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    if let version = app.version, !version.isEmpty {
                        Text("版本 \(version)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer()

                Button {
                    Task { await state.refreshApp(app) }
                } label: {
                    if let renewal = state.renewal(for: app), renewal.isActive {
                        HStack(spacing: 6) {
                            ProgressView()
                                .controlSize(.small)
                            Text(renewal.percentText)
                                .monospacedDigit()
                        }
                    } else {
                        Text("续签")
                    }
                }
                .buttonStyle(.bordered)
                .disabled(state.isLoading || state.isRenewing(app))
            }

            expiryRow

            lastRenewalRow

            Divider()

            Toggle(isOn: autoRefreshBinding) {
                Label("自动续签", systemImage: "clock.arrow.circlepath")
                    .font(.subheadline)
            }
            .disabled(state.isLoading)
        }
        .padding()
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
    }

    private func renewalRow(_ renewal: RenewalProgress) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Label(
                    renewal.stageText,
                    systemImage: renewal.isFailed
                        ? "xmark.circle.fill"
                        : (renewal.isActive
                            ? "arrow.triangle.2.circlepath"
                            : "checkmark.circle.fill")
                )
                .font(.subheadline.weight(.medium))
                .foregroundStyle(renewal.isFailed ? .red
                    : (renewal.isActive ? .blue : .green))
                Spacer()
                Text(renewal.percentText)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
            ProgressView(value: min(max(renewal.progress, 0), 1))
                .tint(renewal.isFailed ? .red
                    : (renewal.isActive ? .blue : .green))
        }
    }

    private var appIcon: some View {
        AppIconImage(iconURL: app.iconURL)
            .frame(width: 48, height: 48)
            .clipShape(RoundedRectangle(cornerRadius: 11))
    }

    @ViewBuilder
    private var expiryRow: some View {
        // 剩余文案统一用 Core 的 remainingText（服务端 remainingSecs / expiresAt 推导），
        // 视图只负责颜色和进度条，不再自算一套倒计时文案。
        VStack(alignment: .leading, spacing: 6) {
            if let renewal = state.renewal(for: app) {
                // 续签进度就在到期时间行变进度条，完成后
                // overview 刷新到期时间自动恢复剩余显示。
                renewalRow(renewal)
            } else {
            HStack {
                Label(app.remainingText, systemImage: "timer")
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(countdownColor)
                Spacer()
                if let expiresDate = app.expiresDate {
                    Text("到期 \(expiresDate.formatted(date: .abbreviated, time: .shortened))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            if let expiresDate = app.expiresDate {
                // 以 7 天签名周期为满格画剩余进度。
                ProgressView(
                    value: min(max(expiresDate.timeIntervalSinceNow / (7 * 24 * 3600), 0), 1)
                )
                .tint(countdownColor)
            }
            }
        }
    }

    /// 上次续签一行：优先服务端 lastRefreshed 时间；
    /// 若最近任务失败且比上次续签还新，如实显示失败结果，
    /// 不让旧的成功时间盖住刚失败的事实；都没有显示暂无记录。
    @ViewBuilder
    private var lastRenewalRow: some View {
        let lastJob = state.lastJob(for: app)
        let lastJobDate = lastJob?.updatedAt ?? lastJob?.createdAt
        if let lastJob, lastJob.isFailed,
           app.lastRefreshedDate == nil
            || (lastJobDate ?? .distantPast) > (app.lastRefreshedDate ?? .distantPast) {
            Label(
                "上次续签失败"
                    + (lastJobDate.map { " · \($0.formatted(date: .abbreviated, time: .shortened))" } ?? ""),
                systemImage: "xmark.circle"
            )
            .font(.caption)
            .foregroundStyle(.red)
        } else if let lastRefreshed = app.lastRefreshedDate {
            Label(
                "上次续签 \(lastRefreshed.formatted(date: .abbreviated, time: .shortened))",
                systemImage: "clock.arrow.circlepath"
            )
            .font(.caption)
            .foregroundStyle(.secondary)
        } else if let lastJob {
            Label(
                "上次任务：\(lastJob.statusText)"
                    + (lastJobDate.map { " · \($0.formatted(date: .abbreviated, time: .shortened))" } ?? ""),
                systemImage: lastJob.isCancelled ? "slash.circle" : "checkmark.circle"
            )
            .font(.caption)
            .foregroundStyle(.secondary)
        } else {
            Label("上次续签：暂无记录", systemImage: "clock.arrow.circlepath")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private var countdownColor: Color {
        if app.isExpired {
            return .red
        }
        let remainingSecs = app.remainingSecs
            ?? app.expiresDate.map { Int($0.timeIntervalSinceNow) }
        guard let remainingSecs else { return .secondary }
        return remainingSecs <= 2 * 24 * 3600 ? .orange : .green
    }

    /// 开关状态以服务端字段 `app.refreshEnabled` 为准，拨动时请状态层切换并回写列表。
    private var autoRefreshBinding: Binding<Bool> {
        Binding(
            get: { app.refreshEnabled },
            set: { _ in
                Task { await state.toggleAuto(app) }
            }
        )
    }
}

/// 已选好、等确认安装的 IPA 文件。
private struct PendingIPA: Identifiable {
    let url: URL
    let fileSize: Int64?

    var id: String { url.absoluteString }
    var fileName: String { url.lastPathComponent }
    var fileSizeText: String {
        guard let fileSize else { return "大小未知" }
        return ByteCountFormatter.string(fromByteCount: fileSize, countStyle: .file)
    }
}

/// 装 IPA 确认页：核对文件名、大小和目标设备，点「开始安装」上传入队。
///
/// 只列能安装的设备（只有配对记录、服务端没建档的设备不列，Core 也会拦）。
/// 没有可安装设备时如实说明并禁用按钮。上传中显示真实进度、禁止重复点；
/// 入队成功关页（提示走 noticeMessage 浮条），失败留在本页显示中文原因。
private struct InstallIPAConfirmSheet: View {
    @EnvironmentObject private var state: AppState
    @Environment(\.dismiss) private var dismiss
    let pending: PendingIPA
    /// 重新选择文件（关本页并重开文件选择器）。
    let onReselect: () -> Void

    @State private var selectedDeviceId: FlexibleID?
    @State private var errorText: String?

    private var installableDevices: [DeviceItem] {
        state.devices.filter { !$0.isPairingOnly }
    }

    private var selectedDevice: DeviceItem? {
        installableDevices.first { $0.id == selectedDeviceId }
            ?? installableDevices.first
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("安装包") {
                    LabeledContent("文件名", value: pending.fileName)
                    LabeledContent("大小", value: pending.fileSizeText)
                }

                Section("安装到") {
                    if installableDevices.isEmpty {
                        Label(
                            "还没有可安装的设备。还没完成配对注入，请连电脑打开签名助手，用快捷安装/添加设备补一次，不用手填令牌；补好后下拉刷新。",
                            systemImage: "iphone.slash"
                        )
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    } else {
                        Picker("设备", selection: deviceSelection) {
                            ForEach(installableDevices) { device in
                                Text(device.displayName).tag(Optional(device.id))
                            }
                        }
                    }
                }

                if state.isUploadingIPA {
                    Section("上传中") {
                        ProgressView(value: min(max(state.uploadProgress, 0), 1))
                        Text("已上传 \(Int(min(max(state.uploadProgress, 0), 1) * 100))%，传完会加入安装队列。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }

                if let errorText {
                    Section {
                        Label(errorText, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red)
                    }
                }

                Section {
                    Button {
                        Task { await startInstall() }
                    } label: {
                        Label("开始安装", systemImage: "arrow.down.app")
                    }
                    .disabled(selectedDevice == nil || state.isUploadingIPA)

                    Button("重新选择文件") {
                        onReselect()
                    }
                    .disabled(state.isUploadingIPA)
                } footer: {
                    Text("上传完成后任务会出现在「队列」里，装没装好以队列结果为准。")
                }
            }
            .navigationTitle("安装")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                        .disabled(state.isUploadingIPA)
                }
            }
            .onAppear {
                if selectedDeviceId == nil {
                    selectedDeviceId = installableDevices.first?.id
                }
            }
        }
        .presentationDetents([.medium, .large])
        .interactiveDismissDisabled(state.isUploadingIPA)
    }

    private var deviceSelection: Binding<FlexibleID?> {
        Binding(
            get: { selectedDevice?.id },
            set: { selectedDeviceId = $0 }
        )
    }

    private func startInstall() async {
        guard let device = selectedDevice, !state.isUploadingIPA else { return }
        errorText = nil
        let result = await state.installIPA(fileURL: pending.url, device: device)
        if result != nil {
            dismiss()
        } else {
            // 失败原因在本页展示并清掉状态层那份，避免关页后主界面再弹一次。
            errorText = state.errorMessage ?? "安装入队失败，请稍后再试。"
            state.errorMessage = nil
        }
    }
}


/// 应用图标：经 APIClient 带令牌头取图并缓存（裸 AsyncImage
/// 带不了令牌头，服务端会拒）；取不到回退占位图。
private struct AppIconImage: View {
    @EnvironmentObject private var state: AppState
    let iconURL: String?
    @State private var image: UIImage?

    var body: some View {
        Group {
            if let image {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFit()
            } else {
                Image(systemName: "app.fill")
                    .font(.system(size: 28))
                    .foregroundStyle(.secondary)
            }
        }
        .task(id: iconURL) {
            guard let data = await state.api.appIconData(iconURL: iconURL),
                  let loaded = UIImage(data: data)
            else { return }
            image = loaded
        }
    }
}
