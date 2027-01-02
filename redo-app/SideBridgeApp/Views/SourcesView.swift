import SwiftUI

/// 「软件源」：添加 AltStore / SideStore 格式的软件源，浏览源里的应用并下载安装。
///
/// 契约（与 Core 对齐）：
/// - `SourceStore` 由本页持有（入口只注入了 `AppState`），详情页共用同一份；
/// - 源列表、刷新、添加、删除、下载安装都走 `SourceStore`，报错走它的
///   `errorMessage` 弹窗，不在视图里另造一套状态；
/// - 已安装标记按 `AppState.apps` 的 bundleId 判断（签名后可能带团队后缀，
///   以原包名为前缀也算已安装）；安装设备只列非 pairingOnly 的设备；
/// - 「有更新」标记走 `SourceStore.updateInfo(for:installedApps:)`：
///   源刷新或已装列表变化后自动重算，列表行左划、详情页按钮都可直接
///   更新（走现有 `SourceStore.install` 流程）；
/// - 下载进度看 `downloadProgress`，上传入队进度看 `AppState.uploadProgress`，
///   入队成功走全局 noticeMessage 浮条，最终成败在「队列」里看。
struct SourcesView: View {
    @EnvironmentObject private var state: AppState
    @StateObject private var store = SourceStore()

    /// 待添加的软件源地址输入。
    @State private var newSourceText = ""
    /// 搜索关键词（应用名称 / 副标题 / 开发者 / 包名）。
    @State private var searchText = ""
    /// 待确认删除的软件源；非 nil 时弹确认框。
    @State private var pendingRemoval: SourceEntry?
    @FocusState private var addFieldFocused: Bool
    @State private var showingAddField = false

    /// 已安装应用的包名（小写），用于给源里的应用打「已安装」标记。
    private var installedBundleIds: [String] {
        state.apps.compactMap { app in
            guard let bundleId = app.bundleId, !bundleId.isEmpty else { return nil }
            return bundleId.lowercased()
        }
    }

    /// 按搜索词过滤后的源与应用；源名命中时整源应用都保留。
    private var filteredSources: [FilteredSource] {
        let keyword = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return store.entries.compactMap { entry in
            let apps = entry.source?.apps ?? []
            guard !keyword.isEmpty else {
                return FilteredSource(entry: entry, apps: apps)
            }
            if entry.displayName.localizedCaseInsensitiveContains(keyword) {
                return FilteredSource(entry: entry, apps: apps)
            }
            let matched = apps.filter { app in
                app.name.localizedCaseInsensitiveContains(keyword)
                    || (app.subtitle?.localizedCaseInsensitiveContains(keyword) ?? false)
                    || (app.developerName?.localizedCaseInsensitiveContains(keyword) ?? false)
                    || app.bundleIdentifier.localizedCaseInsensitiveContains(keyword)
            }
            return matched.isEmpty ? nil : FilteredSource(entry: entry, apps: matched)
        }
    }

    var body: some View {
        NavigationStack {
            List {
                if showingAddField {
                    addSection
                }

                if store.entries.isEmpty {
                    emptyStateSection
                } else if filteredSources.isEmpty {
                    noSearchResultSection
                } else {
                    ForEach(filteredSources) { filtered in
                        sourceSection(filtered)
                    }
                }
            }
            .navigationTitle("软件源")
            .searchable(
                text: $searchText,
                prompt: "搜索应用名称、开发者或包名"
            )
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        Task {
                            await store.refreshAll()
                            // 已装版本也要最新，更新标记才准。
                            await state.loadOverview()
                        }
                    } label: {
                        Label("刷新全部", systemImage: "arrow.clockwise")
                    }
                    .disabled(store.entries.isEmpty || store.isLoading)
                    Button {
                        withAnimation { showingAddField.toggle() }
                        if showingAddField { addFieldFocused = true }
                    } label: {
                        Label("添加软件源", systemImage: "plus")
                    }
                }
            }
            .refreshable {
                await store.refreshAll()
                await state.loadOverview()
            }
            .task {
                await store.loadIfNeeded()
                if state.apps.isEmpty {
                    await state.loadOverview()
                }
            }
            .alert("提示", isPresented: errorAlertBinding) {
                Button("好", role: .cancel) {}
            } message: {
                Text(store.errorMessage ?? "")
            }
            .confirmationDialog(
                "删除这个软件源？",
                isPresented: removalConfirmationBinding,
                titleVisibility: .visible,
                presenting: pendingRemoval
            ) { entry in
                Button("删除源", role: .destructive) {
                    store.remove(entry)
                }
                Button("取消", role: .cancel) {}
            } message: { entry in
                Text("将删除「\(entry.displayName)」（\(entry.url)），只删本机记录，不影响已安装的应用。")
            }
        }
    }

    // MARK: - 添加软件源

    private var addSection: some View {
        Section {
            TextField("粘贴软件源地址（https://…）", text: $newSourceText)
                .keyboardType(.URL)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .submitLabel(.done)
                .focused($addFieldFocused)
                .onSubmit { addSource() }
                .onChange(of: newSourceText) { _, value in
                    // 粘贴完整地址自动拉取，不用再点添加按钮。
                    let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
                    if text.hasPrefix("http://") || text.hasPrefix("https://") {
                        Task {
                            try? await Task.sleep(for: .milliseconds(600))
                            if newSourceText.trimmingCharacters(in: .whitespacesAndNewlines) == text {
                                addSource()
                            }
                        }
                    }
                }
                .disabled(store.isLoading)

        } header: {
            Text("添加软件源")
        } footer: {
            Text("支持 AltStore / SideStore 格式的软件源。添加时会先拉取校验，地址不对或拉不到不会保存。")
        }
    }

    private func addSource() {
        let text = newSourceText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !store.isLoading else { return }
        Task {
            if await store.add(text) {
                newSourceText = ""
                addFieldFocused = false
                showingAddField = false
            }
        }
    }

    // MARK: - 空状态

    private var emptyStateSection: some View {
        Section {
            VStack(spacing: 12) {
                Image(systemName: "tray.full")
                    .font(.system(size: 44))
                    .foregroundStyle(.secondary)
                Text("还没有软件源")
                    .font(.headline)
                Text("点右上角加号粘贴软件源地址，源里的应用会显示在这里，点进去就能下载安装。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 24)
            .listRowBackground(Color.clear)
        }
    }

    private var noSearchResultSection: some View {
        Section {
            VStack(spacing: 12) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 40))
                    .foregroundStyle(.secondary)
                Text("没有找到应用")
                    .font(.headline)
                Text("没有应用匹配「\(searchText)」，换个关键词试试。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 24)
            .listRowBackground(Color.clear)
        }
    }

    // MARK: - 单个软件源

    private func sourceSection(_ filtered: FilteredSource) -> some View {
        let entry = filtered.entry
        // 这个源里有几个已装应用可更新，写在源标题行，刷新后自动变。
        let updateCount = (entry.source?.apps ?? []).filter {
            store.hasUpdate(for: $0, installedApps: state.apps)
        }.count
        return Section {
            // 刷新/删除改右划手势，不占按钮行。
            Text("右划这一行可刷新或删除这个源")
                .font(.caption)
                .foregroundStyle(.secondary)
                .swipeActions(edge: .leading, allowsFullSwipe: false) {
                    Button {
                        Task {
                            await store.refresh(entry)
                            await state.loadOverview()
                        }
                    } label: {
                        Label("刷新", systemImage: "arrow.clockwise")
                    }
                    .tint(.blue)
                    Button(role: .destructive) {
                        pendingRemoval = entry
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                }

            if let error = entry.error {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.subheadline)
                    .foregroundStyle(.red)
            }

            if entry.source == nil {
                if store.isLoading {
                    HStack(spacing: 8) {
                        ProgressView()
                            .controlSize(.small)
                        Text("正在加载这个源…")
                            .foregroundStyle(.secondary)
                    }
                } else if entry.error == nil {
                    Text("还没有应用数据，右划源行刷新拉取。")
                        .foregroundStyle(.secondary)
                }
            } else if filtered.apps.isEmpty {
                Text(searchText.isEmpty
                    ? "这个源里暂时没有应用。"
                    : "这个源里没有匹配搜索的应用。")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(Array(filtered.apps.enumerated()), id: \.offset) { pair in
                    appRow(pair.element, sourceName: entry.displayName)
                }
            }
        } header: {
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.displayName)
                    .font(.headline)
                    .foregroundStyle(.primary)
                Text(entry.url)
                    .font(.caption)
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 8) {
                    if let lastUpdated = entry.lastUpdated {
                        Text("上次刷新：\(lastUpdated.formatted(date: .abbreviated, time: .shortened))")
                    } else {
                        Text("尚未刷新")
                    }
                    if let source = entry.source {
                        Text("共 \(source.apps.count) 个应用")
                    }
                    if updateCount > 0 {
                        Text("\(updateCount) 个有更新")
                            .fontWeight(.semibold)
                            .foregroundStyle(.orange)
                    }
                }
                .font(.caption)
            }
            .textCase(nil)
        }
    }

    private func appRow(_ app: AltSourceApp, sourceName: String) -> some View {
        let update = store.updateInfo(for: app, installedApps: state.apps)
        return NavigationLink {
            SourceAppDetailView(store: store, app: app, sourceName: sourceName)
                .environmentObject(state)
        } label: {
            HStack(spacing: 12) {
                SourceAppIcon(iconURL: app.iconURL, size: 48)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(app.name)
                            .font(.headline)
                            .lineLimit(1)
                        if update != nil {
                            Text("有更新")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(.orange)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.orange.opacity(0.15), in: Capsule())
                        } else if sourceAppIsInstalled(
                            app, installedBundleIds: installedBundleIds) {
                            Text("已安装")
                                .font(.caption2.weight(.medium))
                                .foregroundStyle(.green)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(.green.opacity(0.15), in: Capsule())
                        }
                    }
                    if let subtitle = app.subtitle, !subtitle.isEmpty {
                        Text(subtitle)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else if let developerName = app.developerName, !developerName.isEmpty {
                        Text(developerName)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }

                Spacer()

                if store.installingAppId == app.id {
                    VStack(alignment: .trailing, spacing: 2) {
                        ProgressView()
                            .controlSize(.small)
                        Text("下载中 \(sourcePercentText(store.downloadProgress))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                } else if let update {
                    VStack(alignment: .trailing, spacing: 2) {
                        Text("可更新到 \(update.latestVersion)")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.orange)
                            .lineLimit(1)
                        if let installedVersion = update.installedVersion {
                            Text("已安装 \(installedVersion)")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                } else if let newest = app.newestVersion {
                    Text("版本 \(newest.version)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            .padding(.vertical, 2)
        }
        // 有更新时左划直接更新，不用先点进详情；点行本身仍进详情。
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if let update {
                Button {
                    Task { await startUpdate(update) }
                } label: {
                    Label("更新", systemImage: "arrow.down.circle.fill")
                }
                .tint(.orange)
                .disabled(store.installingAppId != nil || state.isUploadingIPA)
            }
        }
    }

    /// 列表里直接更新：走现有下载签名安装流程，装源里的最新版到本机；
    /// 失败原因走 `store.errorMessage` 弹窗，与详情页一致。
    private func startUpdate(_ update: SourceUpdateInfo) async {
        guard store.installingAppId == nil, !state.isUploadingIPA else {
            store.errorMessage = "已有应用正在下载安装，请等它完成。"
            return
        }
        guard let device = state.ownDevice
            ?? state.devices.first(where: { !$0.isPairingOnly }) else {
            store.errorMessage = "还没有可安装的设备，请先完成设备接入后再更新。"
            return
        }
        await store.install(
            app: update.sourceApp, version: update.version,
            device: device, state: state)
    }

    // MARK: - 弹窗绑定

    /// 把 `store.errorMessage` 桥接成弹窗开关；关闭弹窗时清空错误信息。
    private var errorAlertBinding: Binding<Bool> {
        Binding(
            get: { store.errorMessage != nil },
            set: { presented in
                if !presented {
                    store.errorMessage = nil
                }
            }
        )
    }

    private var removalConfirmationBinding: Binding<Bool> {
        Binding(
            get: { pendingRemoval != nil },
            set: { presented in
                if !presented {
                    pendingRemoval = nil
                }
            }
        )
    }
}

/// 过滤后的一组「源 + 要显示的应用」，供列表按源分节。
private struct FilteredSource: Identifiable {
    let entry: SourceEntry
    let apps: [AltSourceApp]
    var id: String { entry.id }
}

/// 应用详情：介绍、选版本、选设备、下载并安装。
///
/// 安装走 `SourceStore.install`（先下载 IPA 再入签名安装队列）；
/// 失败原因在本页弹窗并清掉状态层那份，避免返回列表后再弹一次。
private struct SourceAppDetailView: View {
    @EnvironmentObject private var state: AppState
    @ObservedObject var store: SourceStore
    let app: AltSourceApp
    let sourceName: String

    /// 选中的版本下标（默认最新版，不假设源把版本排好序）；
    /// 用下标避免同版本重复条目时 Picker 标签冲突。
    @State private var selectedVersionIndex = 0
    /// 是否已把默认选中切到最新版，避免每次出现都覆盖用户手选的版本。
    @State private var didSelectNewestVersion = false
    @State private var selectedDeviceId: FlexibleID?
    /// 本页安装失败的提示文案；非 nil 时弹窗。
    @State private var installErrorText: String?

    private var selectedVersion: AltSourceVersion? {
        guard app.versions.indices.contains(selectedVersionIndex) else {
            return app.newestVersion
        }
        return app.versions[selectedVersionIndex]
    }

    /// 最新版在版本列表里的下标（源没排好序时不一定是 0）。
    private var newestVersionIndex: Int? {
        guard let newest = app.newestVersion else { return nil }
        return app.versions.firstIndex { $0.id == newest.id }
    }

    /// 能安装的设备（只有配对记录、服务端没建档的设备不列，Core 也会拦）。
    private var installableDevices: [DeviceItem] {
        state.devices.filter { !$0.isPairingOnly }
    }

    private var selectedDevice: DeviceItem? {
        // 默认本机，不再让用户选设备。
        state.ownDevice ?? installableDevices.first
    }

    private var isInstallingThisApp: Bool {
        store.installingAppId == app.id
    }

    private var isBusy: Bool {
        store.installingAppId != nil || state.isUploadingIPA
    }

    /// 命中的已装记录（包名相同优先，其次签名后的「原包名.团队号」）。
    private var installedApp: AppItem? {
        SourceStore.installedApp(
            forBundleIdentifier: app.bundleIdentifier, in: state.apps)
    }

    private var isInstalled: Bool { installedApp != nil }

    /// 有没有新版：源里最新版严格比已装版本新才有，口径见 Core。
    private var updateInfo: SourceUpdateInfo? {
        store.updateInfo(for: app, installedApps: state.apps)
    }

    /// 当前选中的版本是不是一次更新（比已装版本新），决定按钮写
    /// 「更新」还是「安装」；手选旧版时写回「安装」，不误导。
    private var selectedIsUpdate: Bool {
        guard let selectedVersion, let installedApp else { return false }
        return SourceStore.isNewerVersion(
            selectedVersion.version, than: installedApp.version)
    }

    var body: some View {
        List {
            headerSection
            if let updateInfo {
                updateSection(updateInfo)
            }
            descriptionSection
            versionSection

            if isInstallingThisApp {
                progressSection
            } else if store.installingAppId != nil {
                Section {
                    Label(
                        "已有其他应用正在下载安装，请等它完成后再装这个。",
                        systemImage: "hourglass"
                    )
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                }
            }

        }
        .navigationTitle(app.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    Task { await startInstall() }
                } label: {
                    if isInstallingThisApp {
                        ProgressView().controlSize(.small)
                    } else {
                        Text(selectedIsUpdate ? "更新" : "安装")
                            .fontWeight(.semibold)
                    }
                }
                .disabled(selectedVersion == nil || selectedDevice == nil || isBusy)
            }
        }
        .task {
            if !didSelectNewestVersion {
                didSelectNewestVersion = true
                if let newestVersionIndex {
                    selectedVersionIndex = newestVersionIndex
                }
            }
            if selectedDeviceId == nil {
                selectedDeviceId = installableDevices.first?.id
            }
            if state.devices.isEmpty {
                await state.loadOverview()
                if selectedDeviceId == nil {
                    selectedDeviceId = installableDevices.first?.id
                }
            }
        }
        .onChange(of: state.devices.map(\.id)) { _, _ in
            if selectedDevice == nil || selectedDeviceId == nil {
                selectedDeviceId = installableDevices.first?.id
            }
        }
        .alert("提示", isPresented: installErrorBinding) {
            Button("好", role: .cancel) {}
        } message: {
            Text(installErrorText ?? "")
        }
    }

    // MARK: - 头部与介绍

    private var headerSection: some View {
        Section {
            HStack(alignment: .top, spacing: 14) {
                SourceAppIcon(iconURL: app.iconURL, size: 72)

                VStack(alignment: .leading, spacing: 4) {
                    Text(app.name)
                        .font(.title3.weight(.semibold))
                    if let developerName = app.developerName, !developerName.isEmpty {
                        Text(developerName)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    if !app.bundleIdentifier.isEmpty {
                        Text(app.bundleIdentifier)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    if let updateInfo {
                        Label(
                            "有更新：已安装 \(updateInfo.installedVersion ?? "未知版本")，"
                                + "可更新到 \(updateInfo.latestVersion)",
                            systemImage: "arrow.down.circle.fill"
                        )
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.orange)
                    } else if isInstalled {
                        Label(
                            installedApp?.version.flatMap {
                                $0.isEmpty ? nil : "已安装版本 \($0)"
                            } ?? "已安装",
                            systemImage: "checkmark.circle.fill"
                        )
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.green)
                    }
                }
            }
            .padding(.vertical, 4)

            LabeledContent("来自软件源", value: sourceName)
        }
    }

    /// 有新版时的更新入口：点按钮直接下载最新版走现有签名安装流程，
    /// 不用再去版本选择器里找。
    private func updateSection(_ update: SourceUpdateInfo) -> some View {
        Section {
            Button {
                Task { await startInstall(version: update.version) }
            } label: {
                HStack(spacing: 8) {
                    Label(
                        "更新到版本 \(update.latestVersion)",
                        systemImage: "arrow.down.circle.fill"
                    )
                    .fontWeight(.semibold)
                    Spacer()
                    if isInstallingThisApp {
                        ProgressView().controlSize(.small)
                    }
                }
            }
            .foregroundStyle(.orange)
            .disabled(isBusy || selectedDevice == nil)
        } header: {
            Text("有更新")
        } footer: {
            if selectedDevice == nil {
                Text("还没有可安装的设备，请先完成设备接入后再更新。")
            } else {
                Text("已安装版本 \(update.installedVersion ?? "未知")，点更新会下载新版并加入签名安装队列，最终结果在「队列」里看。")
            }
        }
    }

    private var descriptionSection: some View {
        Section("介绍") {
            if let subtitle = app.subtitle, !subtitle.isEmpty {
                Text(subtitle)
                    .font(.subheadline.weight(.medium))
            }
            if let description = app.localizedDescription, !description.isEmpty {
                Text(description)
                    .font(.subheadline)
            } else if app.subtitle?.isEmpty != false {
                Text("这个应用没有提供介绍。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }

    // MARK: - 选版本

    private var versionSection: some View {
        Section("选择版本") {
            if app.versions.isEmpty {
                Label(
                    "这个应用没有可下载的版本，无法安装。",
                    systemImage: "exclamationmark.triangle.fill"
                )
                .font(.subheadline)
                .foregroundStyle(.secondary)
            } else {
                Picker("版本", selection: $selectedVersionIndex) {
                    ForEach(Array(app.versions.enumerated()), id: \.offset) { pair in
                        Text(versionPickerText(
                            index: pair.offset, version: pair.element))
                            .tag(pair.offset)
                    }
                }
                .disabled(isBusy)

                if let version = selectedVersion {
                    LabeledContent("大小", value: version.sizeText ?? "未知")
                    LabeledContent("发布日期", value: sourceVersionDateText(version.date))
                    if let notes = version.localizedDescription, !notes.isEmpty {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("更新说明")
                                .font(.subheadline.weight(.medium))
                            Text(notes)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    // MARK: - 进度

    private var progressSection: some View {
        Section(state.isUploadingIPA ? "上传中" : "下载中") {
            if state.isUploadingIPA {
                ProgressView(value: min(max(state.uploadProgress, 0), 1))
                Text("正在上传到服务器 \(sourcePercentText(state.uploadProgress))，传完会加入安装队列。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            } else {
                ProgressView(value: min(max(store.downloadProgress, 0), 1))
                Text("正在下载安装包 \(sourcePercentText(store.downloadProgress))，下载完会自动上传签名。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
    }

    /// 版本选择器文案：标出最新版、有更新的版本与当前已装版本，
    /// 免得用户对着一串版本号猜哪个是哪个。
    private func versionPickerText(
        index: Int, version: AltSourceVersion
    ) -> String {
        var text = "版本 \(version.version)"
        if index == newestVersionIndex {
            text += updateInfo != nil ? "（最新，有更新）" : "（最新）"
        } else if let installedApp,
                  SourceStore.compareVersion(
                      version.version, installedApp.version) == .orderedSame {
            text += "（已安装）"
        }
        return text
    }

    /// 安装/更新共用：不传版本时装选择器选中的，更新按钮直接传最新版。
    private func startInstall(version: AltSourceVersion? = nil) async {
        guard let version = version ?? selectedVersion,
              let device = selectedDevice,
              !isBusy else { return }
        installErrorText = nil
        store.errorMessage = nil
        await store.install(app: app, version: version, device: device, state: state)
        if let message = store.errorMessage {
            // 失败原因在本页弹窗并清掉状态层那份，避免返回列表后再弹一次。
            installErrorText = message
            store.errorMessage = nil
        }
    }

    private var installErrorBinding: Binding<Bool> {
        Binding(
            get: { installErrorText != nil },
            set: { presented in
                if !presented {
                    installErrorText = nil
                }
            }
        )
    }
}

/// 源应用图标：图标是源站的公开图片，直接 AsyncImage 拉取；取不到回退占位图。
private struct SourceAppIcon: View {
    let iconURL: String?
    let size: CGFloat

    var body: some View {
        AsyncImage(url: iconURL.flatMap { URL(string: $0) }) { phase in
            switch phase {
            case .success(let image):
                image
                    .resizable()
                    .scaledToFit()
            default:
                Image(systemName: "app.fill")
                    .font(.system(size: size * 0.55))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(.quaternary)
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.22))
    }
}

/// 是否已安装：包名相同算已安装；签名后的包名常是「原包名.团队号」，
/// 以原包名为前缀也算。入参包名须已转小写。
private func sourceAppIsInstalled(
    _ app: AltSourceApp, installedBundleIds: [String]
) -> Bool {
    let target = app.bundleIdentifier.lowercased()
    guard !target.isEmpty else { return false }
    return installedBundleIds.contains { $0 == target || $0.hasPrefix(target + ".") }
}

/// 进度百分比文案（0…1 夹取后取整）。
private func sourcePercentText(_ progress: Double) -> String {
    "\(Int(min(max(progress, 0), 1) * 100))%"
}

/// 版本发布日期文案：能解析的日期按中文习惯显示，解析不了原样显示，没有则「未知」。
private func sourceVersionDateText(_ raw: String?) -> String {
    guard let raw, !raw.trimmingCharacters(in: .whitespaces).isEmpty else {
        return "未知"
    }
    let text = raw.trimmingCharacters(in: .whitespaces)
    let iso = ISO8601DateFormatter()
    if let date = iso.date(from: text) {
        return date.formatted(date: .abbreviated, time: .omitted)
    }
    for format in ["yyyy-MM-dd", "yyyy/MM/dd", "yyyy-MM-dd HH:mm:ss"] {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.dateFormat = format
        if let date = formatter.date(from: text) {
            return date.formatted(date: .abbreviated, time: .omitted)
        }
    }
    return text
}
