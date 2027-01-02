import Foundation
import Combine

/// 单个应用续签进度（像 SideStore 一样在应用卡片上走进度条，
/// 不只是一个转圈按钮）：上报 IP、排队、服务端任务阶段与百分比，
/// 失败/完成保留一小会儿再清，失败同时弹窗提醒。
struct RenewalProgress: Equatable {
    var jobId: FlexibleID?
    var progress: Double
    var stageText: String
    var isActive: Bool
    var isFailed: Bool

    var percentText: String { "\(Int(min(max(progress, 0), 1) * 100))%" }
}

/// 全局状态。最小版只管：应用列表、任务列表、服务端状态、加载与报错。
/// 所有报错文案全中文，直接绑定到界面提示即可。
@MainActor
final class AppState: ObservableObject {
    @Published var apps: [AppItem] = []
    @Published var jobs: [JobItem] = []
    @Published var devices: [DeviceItem] = []
    @Published var status: ServerStatus?
    @Published var settings: ServerSettings?
    /// 用户偏好的传输模式（设置页选择器绑这个）。自动模式下单次
    /// 兜底同步服务器走回环时不改它，下次续签仍先探直连。
    @Published var transportMode: TransportMode = .auto
    /// 本地保存的用户偏好模式；nil 表示还没在本机选过，
    /// 此时先采用服务器模式展示。prepareChannel 按它选路，
    /// 不被服务器上一次兜底同步的回环带偏。
    @Published var preferredMode: TransportMode?
    /// 服务器当前实际模式（overview/settings/同步成功后更新）；
    /// 与偏好不一致时多半是自动兜底同步的回环，如实展示不混淆。
    @Published var serverTransportMode: TransportMode?
    /// 直连 lockdown（62078 QueryType）最近一次检测结果；nil=还没检测。
    @Published var directAvailable: Bool?
    /// 回环 minimuxer 最近一次真检测结果；nil=还没检测。
    @Published var loopbackAvailable: Bool?
    /// 当前通道文案（按偏好模式 + 最近检测结果如实选路）。
    @Published var currentChannelText: String = "尚未检测通道"
    @Published var isCheckingChannels = false
    /// 最近一次通道检测完成时间；nil=还没检测过。
    @Published var lastChannelCheck: Date?
    @Published var isLoading = false
    @Published var errorMessage: String?
    /// 操作成功的一句话提示（如“已加入续签队列”），界面展示后自行清空。
    @Published var noticeMessage: String?
    /// 检查更新结果文案；nil 表示还没查过。
    @Published var updateMessage: String?
    /// 查到的新版（版本号比本机新才有）；nil 表示没有新版/还没查。
    @Published var availableUpdate: SelfUpdateInfo?
    @Published var isCheckingUpdate = false
    /// 手机自更新进行中；进度只走这一条（下载→签名→直连安装），
    /// 不再叠第二个百分比。
    @Published var isSelfUpdating = false
    @Published var selfUpdateProgress: Double = 0
    @Published var selfUpdateStage: String?
    /// 打开软件静默查到新版时要弹的提示（界面只显示版本号）；
    /// 手动检查不走这里，设置页直接展示结果与安装按钮。
    @Published var updatePrompt: SelfUpdateInfo?
    /// 管理功能是否已用管理员密码临时解锁（仅本次运行；重新锁定或退出应用后恢复锁定）。
    @Published var isAdminUnlocked = false
    /// IPA 上传中与已发送比例（0…1）；上传完只代表入队，不代表装好。
    @Published var isUploadingIPA = false
    @Published var uploadProgress: Double = 0
    /// 最近一次安装/只签名入队的任务号，界面可据此在队列里定位。
    @Published var lastInstallJobId: FlexibleID?
    /// 设备令牌是否已在钥匙串里（配对注入导入/旧令牌迁移后刷新，设置页只显示状态）。
    @Published var deviceTokenSaved = false
    /// 正在续签的应用进度（key=应用 id）；卡片进度条与按钮状态都看这里。
    @Published var renewalProgress: [FlexibleID: RenewalProgress] = [:]
    /// 一键续全部进行中（入队阶段；任务本身看 renewalProgress）。
    @Published var isRenewingAll = false
    /// 证书明细（证书管理页拉取；nil=还没拉过）。
    @Published var certificates: [CertificateItem]?
    @Published var certCountValue: Int?
    @Published var certLimitValue: Int?
    /// 最近一次总览失败原因（引导页分步检测用）；成功后清空。
    @Published var lastOverviewError: String?

    private var pollingTask: Task<Void, Never>?
    private var overviewTask: Task<Void, Never>?
    /// 通道检测合并任务：连点检测/续签前检测共用同一次探活，
    /// 不并发探两遍同一端口。
    private var channelCheckTask: Task<Void, Never>?
    private static let preferredModeDefaultsKey = "sidebridge.preferredTransportMode"
    /// 本次续签追踪的任务（jobId -> appId），任务秒失败也要弹窗，
    /// 不能因为第一次拉总览时已经 failed 就只剩一句已入队。
    private var trackedRenewalJobs: [FlexibleID: FlexibleID] = [:]
    private var notifiedRenewalJobs: Set<FlexibleID> = []
    private var missingTrackedPolls: [FlexibleID: Int] = [:]
    private var lastReportedIPKey: String?

    let api: APIClient
    let pairingStore: PairingStore
    let transport: TransportManager

    init(
        api: APIClient = APIClient(),
        pairingStore: PairingStore = PairingStore(),
        transport: TransportManager = TransportManager()
    ) {
        self.api = api
        self.pairingStore = pairingStore
        self.transport = transport
        // 恢复本地保存的偏好模式：上次自动兜底把服务器同步成回环后
        // 重启应用，偏好仍是自动，下次续签照样先探直连。
        if let raw = UserDefaults.standard.string(forKey: Self.preferredModeDefaultsKey) {
            let mode = TransportMode(rawValue: raw)
            self.preferredMode = mode
            self.transportMode = mode
        }
        // 启动先自动导入配对注入配置/迁移旧令牌，设置页状态一打开就是准的；
        // loadOverview 前还会再跑一次（幂等），覆盖运行中刚注入的情况。
        api.bootstrapCredentials()
        self.deviceTokenSaved = api.hasDeviceToken
    }

    var hasToken: Bool { api.hasToken }
    var hasDeviceToken: Bool { deviceTokenSaved }
    var hasActiveJobs: Bool { jobs.contains { $0.isActive } }
    var hasActiveRenewals: Bool {
        renewalProgress.values.contains { $0.isActive } || !trackedRenewalJobs.isEmpty
    }
    func renewal(for app: AppItem) -> RenewalProgress? { renewalProgress[app.id] }
    func isRenewing(_ app: AppItem) -> Bool { renewalProgress[app.id]?.isActive == true }

    // MARK: - 上次续签/任务结果

    /// 某个应用最近一次已结束（完成/失败/取消）的任务；
    /// 进行中的不算上次结果（卡片进度条在显示）。按 appId 对，
    /// 任务没带 appId 时退到 bundleId 对；都没有就不认，避免认错应用。
    func lastJob(for app: AppItem) -> JobItem? {
        mostRecentFinishedJob(in: jobs.filter { job in
            if let appId = job.appId { return appId == app.id }
            if let bundleId = job.bundleId, let appBundleId = app.bundleId {
                return bundleId == appBundleId
            }
            return false
        })
    }

    /// 全局最近一次已结束的任务（续签状态卡的「上次结果」）。
    var lastFinishedJob: JobItem? {
        mostRecentFinishedJob(in: jobs)
    }

    private func mostRecentFinishedJob(in candidates: [JobItem]) -> JobItem? {
        candidates
            .filter(\.isFinished)
            .enumerated()
            .max { lhs, rhs in
                let leftDate = lhs.element.updatedAt ?? lhs.element.createdAt ?? .distantPast
                let rightDate = rhs.element.updatedAt ?? rhs.element.createdAt ?? .distantPast
                if leftDate != rightDate { return leftDate < rightDate }
                // 时间相同/都没有时，列表里靠前的（服务端较新）优先。
                return lhs.offset > rhs.offset
            }?
            .element
    }

    /// 直连可用性文案：没检测过就说没检测，不假装可用。
    var directAvailabilityText: String { availabilityText(directAvailable) }
    /// 回环可用性文案（真检测结果）。
    var loopbackAvailabilityText: String { availabilityText(loopbackAvailable) }

    private func availabilityText(_ available: Bool?) -> String {
        switch available {
        case .some(true): return "可用"
        case .some(false): return "不可用"
        case .none: return isCheckingChannels ? "检测中…" : "未检测"
        }
    }

    // MARK: - 加载总览

    /// 拉 overview + settings，刷新 apps/jobs/devices/status。
    /// 首次打开调用这个即可：不选文件、不登录，没令牌时只报错提示、不弹任何东西。
    func loadOverview() async {
        // 下拉刷新/切页会取消界面任务，请求不能跟着被取消后误报
        // 「连不上服务器（已取消）」：用独立任务跑，重复调用合并
        // 到同一次请求，设置页能拿到状态、我的应用也不会假失败。
        if let overviewTask {
            await overviewTask.value
            return
        }
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.performLoadOverview()
        }
        overviewTask = task
        await task.value
        if overviewTask == task { overviewTask = nil }
    }

    private func performLoadOverview() async {
        // 拉总览前先自动导入签名助手注入的配置（Documents/SideBridgeConfig.json，
        // 导入成功即删文件）并迁移旧版 jasDeviceToken，缺令牌不再让用户手填。
        api.bootstrapCredentials()
        deviceTokenSaved = api.hasDeviceToken
        await run {
            let overview = try await self.api.overview()
            self.apply(overview)
            // settings 拉不到不挡主列表，只把传输模式尽量对齐。
            if let settings = try? await self.api.settings() {
                self.settings = settings
                if let mode = settings.effectiveTransport {
                    self.noteServerTransportMode(mode)
                }
            }
            self.startJobPollingIfNeeded()
        }
        // 打开应用就自动上报本机直连 IP（静默，失败不打扰；
        // 真点续签时还会强制上报一次并如实报错）。
        try? await reportLocalIP(force: false)
    }

    // MARK: - 直连 IP 自动上报

    /// overview 里哪台是本机：注入 UDID 对上优先；对不上且只有
    /// 一台真设备时就是它；多台又对不上宁可不上报，也不把
    /// 本机 IP 写到别的设备记录上。
    var ownDevice: DeviceItem? {
        let real = devices.filter { !$0.isPairingOnly }
        if let udid = api.storedDeviceUDID {
            let normalized = Self.normalizeUDID(udid)
            if let match = real.first(where: {
                $0.udid.map(Self.normalizeUDID) == normalized
            }) {
                return match
            }
        }
        if real.count == 1 { return real.first }
        if let sideBridge = apps.first(where: { $0.bundleId == "com.SideStore.SideStore" }),
           let deviceId = sideBridge.deviceId {
            return real.first { $0.id == deviceId }
        }
        return nil
    }

    private static func normalizeUDID(_ value: String) -> String {
        value.uppercased().filter { $0.isLetter || $0.isNumber }
    }

    /// 自动获取本机直连候选 IP 并上报服务器（不用手填）。
    /// 拿不到可用地址时抛中文错误，续签直接失败提醒，
    /// 不把空 IP 发给服务器再报格式不对。
    @discardableResult
    func reportLocalIP(deviceId: FlexibleID? = nil, force: Bool) async throws -> Bool {
        let candidates = LocalIPAddress.candidates()
        guard !candidates.isEmpty else {
            throw APIError.invalidIPA(
                "没拿到本机直连 IP：请连同一 Wi-Fi（或打开 Tailscale）后再点续签，应用会自动上报，不用手填。"
            )
        }
        guard let targetId = deviceId ?? ownDevice?.id else {
            // 还不知道本机是哪台设备记录时不乱写；续签路径带
            // 应用的 deviceId 时能走到这里说明总览还没拉到。
            if force {
                throw APIError.invalidIPA("还没拿到本机设备记录，请先下拉刷新再点续签。")
            }
            return false
        }
        let key = targetId.value + "|" + candidates.joined(separator: ",")
        if !force, key == lastReportedIPKey { return true }
        let result = try await api.reportDeviceIP(deviceId: targetId, ips: candidates, tsAddress: LocalIPAddress.tailscaleAddress())
        guard result.ok != false else {
            throw APIError.invalidIPA("直连 IP 上报被服务器拒绝，请下拉刷新后重试续签。")
        }
        lastReportedIPKey = key
        if let index = devices.firstIndex(where: { $0.id == targetId }) {
            devices[index].ip = result.ip ?? candidates.first
        }
        return true
    }

    // MARK: - 队列轮询

    /// 有进行中任务时轮询 overview：追踪中的续签每 1 秒一拉
    /// （进度条要跟得上），其余任务每 3 秒。任务到终态发中文
    /// 提示，失败弹窗；轮询失败不刷屏，令牌失效停轮询并提示。
    func startJobPollingIfNeeded() {
        guard hasActiveJobs || hasActiveRenewals, pollingTask == nil else { return }
        pollingTask = Task { [weak self] in
            while !Task.isCancelled {
                let interval: UInt64 = (self?.hasActiveRenewals == true)
                    ? 1_000_000_000 : 3_000_000_000
                try? await Task.sleep(nanoseconds: interval)
                guard let self, !Task.isCancelled else { break }
                let before = Dictionary(
                    uniqueKeysWithValues: self.jobs.filter(\.isActive).map { ($0.id, $0) }
                )
                let trackedBefore = Set(self.trackedRenewalJobs.keys)
                do {
                    let overview = try await self.api.overview()
                    self.apply(overview)
                    // 追踪中的续签已在 apply 里同步进度并弹窗，
                    // 这里只处理没被追踪的任务终态，避免重复提醒。
                    for (id, _) in before where !trackedBefore.contains(id) {
                        guard let now = self.jobs.first(where: { $0.id == id }),
                              now.isFinished else { continue }
                        if now.isFailed {
                            self.errorMessage = "「\(now.title)」失败：\(now.detail.isEmpty ? "服务器未给出原因" : now.detail)"
                        } else if !now.isCancelled {
                            self.noticeMessage = "「\(now.title)」已完成。"
                        }
                    }
                } catch APIError.unauthorized(let detail) {
                    self.errorMessage = detail ?? "令牌已失效，队列轮询已停止，请重新解锁。"
                    break
                } catch {
                    // 单次网络抖动不打扰用户，下一轮再试；任务状态以服务端为准。
                    continue
                }
                if !self.hasActiveJobs && !self.hasActiveRenewals { break }
            }
            self?.pollingTask = nil
        }
    }

    func stopJobPolling() {
        pollingTask?.cancel()
        pollingTask = nil
    }

    // MARK: - 安装 IPA

    /// 上传 IPA 签名安装到指定设备；signOnly=true 只签名不安装，
    /// 任务 done 后用 downloadSignedIPA 取包。入队成功才报已入队，
    /// 最终成败由队列轮询报，不假成功。返回入队结果，失败返回 nil 且 errorMessage 有中文原因。
    @discardableResult
    func installIPA(
        fileURL: URL, device: DeviceItem,
        accountId: FlexibleID? = nil, store: Bool = true, signOnly: Bool = false
    ) async -> InstallIPAResult? {
        guard !device.isPairingOnly else {
            errorMessage = "这台设备只有配对记录、还没在服务器建档，不能安装，请先完成接入。"
            return nil
        }
        guard !isUploadingIPA else {
            errorMessage = "已有 IPA 正在上传，请等它传完再选下一个。"
            return nil
        }
        isUploadingIPA = true
        uploadProgress = 0
        errorMessage = nil
        defer { isUploadingIPA = false }
        do {
            // 真安装要服务器连设备：先检测直连/回环选路
            // （自动时直连优先、回环兜底同步服务器、都不通保持
            // 自动不阻断），再自动上报直连 IP 入队。
            // 只签名不安装不需要设备通道，不挡路。
            if !signOnly {
                await prepareChannel()
                // 本地通道通：只签名+手机自己装；失败直接报错，
                // 不再回退服务器重试。本地通道一开始就不可用时
                // 才走下面服务器入队（唯一路径，不是重试）。
                if localChannelAvailable {
                    do {
                        let signResult = try await api.installIPA(
                            deviceId: device.id, fileURL: fileURL,
                            accountId: accountId, store: store, signOnly: true,
                            onProgress: { [weak self] value in
                                Task { @MainActor in self?.uploadProgress = value * 0.4 }
                            })
                        guard let jobId = signResult.jobId else {
                            throw APIError.network("（服务器没有返回签名任务号）")
                        }
                        lastInstallJobId = jobId
                        noticeMessage = "正在签名，签好后手机本地安装。"
                        try await waitSignJob(jobId: jobId, app: nil)
                        let signedURL = try await api.downloadSignedIPA(jobId: jobId)
                        defer { try? FileManager.default.removeItem(at: signedURL) }
                        let mode = preferredMode ?? transportMode
                        let channel = try await LocalInstaller(pairingStore: pairingStore)
                            .install(ipaURL: signedURL, mode: mode) { [weak self] progress in
                                Task { @MainActor in
                                    self?.uploadProgress = 0.4 + 0.6 * progress.fraction
                                    self?.noticeMessage = progress.stageText
                                }
                            }
                        if let appId = signResult.appId {
                            _ = try? await api.reportLocalInstalled(id: appId)
                        }
                        noticeMessage = "「\(signResult.displayName ?? fileURL.lastPathComponent)」已安装（手机\(channel.displayName)）。"
                        if let overview = try? await api.overview() { apply(overview) }
                        return signResult
                    } catch {
                        if APIError.isCancellation(error) { throw error }
                        throw APIError.invalidIPA(
                            "手机本地安装失败（\(error.localizedDescription)）。")
                    }
                }
                try await reportLocalIP(deviceId: device.id, force: true)
            }
            let result = try await api.installIPA(
                deviceId: device.id, fileURL: fileURL,
                accountId: accountId, store: store, signOnly: signOnly,
                onProgress: { [weak self] value in
                    Task { @MainActor in self?.uploadProgress = value }
                }
            )
            guard result.ok != false, result.jobId != nil else {
                errorMessage = "服务器没有返回任务号，安装未入队，请重试。"
                return nil
            }
            lastInstallJobId = result.jobId
            noticeMessage = signOnly
                ? "「\(result.displayName ?? fileURL.lastPathComponent)」已加入签名队列。"
                : "「\(result.displayName ?? fileURL.lastPathComponent)」已加入安装队列。"
            if let overview = try? await api.overview() { apply(overview) }
            startJobPollingIfNeeded()
            return result
        } catch {
            if !APIError.isCancellation(error) {
                errorMessage = (error as? LocalizedError)?.errorDescription
                    ?? "IPA 上传失败，请稍后再试。"
            }
            return nil
        }
    }

    /// 下载只签名任务的已签包到临时文件；没签完服务端会报错，不给空包。
    func downloadSignedIPA(jobId: FlexibleID) async -> URL? {
        do {
            return try await api.downloadSignedIPA(jobId: jobId)
        } catch {
            if !APIError.isCancellation(error) {
                errorMessage = (error as? LocalizedError)?.errorDescription
                    ?? "已签安装包下载失败，请确认任务已完成后再试。"
            }
            return nil
        }
    }


    private func apply(_ overview: ServerStatus) {
        status = overview
        apps = overview.apps
        jobs = overview.jobs
        devices = overview.devices
        if let mode = overview.transport {
            noteServerTransportMode(mode)
        }
        if let first = overview.notices.first {
            noticeMessage = first
        }
        lastOverviewError = nil
        syncRenewalProgressFromJobs()
        // 到期通知按最新到期时间重排（续签成功后自动顺延）。
        let snapshot = apps
        Task { await ExpiryNotifications.schedule(apps: snapshot) }
    }

    /// 把服务端任务进度同步到应用卡片：排队/阶段/百分比实时走，
    /// 终态成功走满 100%，失败弹窗提醒（哪怕任务在第一次拉
    /// 总览前就已经失败，也能靠追踪的 jobId 找到并提醒）。
    private func syncRenewalProgressFromJobs() {
        guard !trackedRenewalJobs.isEmpty else { return }
        for (jobId, appId) in Array(trackedRenewalJobs) {
            guard let job = jobs.first(where: { $0.id == jobId }) else {
                let missing = (missingTrackedPolls[jobId] ?? 0) + 1
                missingTrackedPolls[jobId] = missing
                if missing >= 30 {
                    trackedRenewalJobs[jobId] = nil
                    missingTrackedPolls[jobId] = nil
                    if var current = renewalProgress[appId], current.isActive {
                        current.isActive = false
                        current.isFailed = true
                        current.stageText = "续签失败"
                        renewalProgress[appId] = current
                    }
                    errorMessage = "续签任务在服务器队列里找不到了，请到队列页核对后再试。"
                    scheduleRenewalClear(appId: appId, jobId: jobId)
                }
                continue
            }
            missingTrackedPolls[jobId] = nil
            let appName = apps.first(where: { $0.id == appId })?.displayName ?? job.title
            if job.isFinished {
                trackedRenewalJobs[jobId] = nil
                renewalProgress[appId] = RenewalProgress(
                    jobId: jobId,
                    progress: job.isFailed || job.isCancelled
                        ? (renewalProgress[appId]?.progress ?? job.progress ?? 0)
                        : 1,
                    stageText: job.isFailed ? "续签失败"
                        : (job.isCancelled ? "已取消" : "续签完成"),
                    isActive: false,
                    isFailed: job.isFailed
                )
                if !notifiedRenewalJobs.contains(jobId) {
                    notifiedRenewalJobs.insert(jobId)
                    if job.isFailed {
                        errorMessage = "「\(appName)」续签失败：\(job.detail.isEmpty ? "服务器未给出原因，请到队列页查看" : job.detail)"
                    } else if job.isCancelled {
                        noticeMessage = "「\(appName)」续签已取消。"
                    } else {
                        noticeMessage = "「\(appName)」续签完成。"
                    }
                }
                scheduleRenewalClear(appId: appId, jobId: jobId)
            } else {
                let serverProgress = job.progress ?? renewalProgress[appId]?.progress ?? 0.08
                renewalProgress[appId] = RenewalProgress(
                    jobId: jobId,
                    // 进度只进不退，阶段照常更新。
                    progress: max(serverProgress, renewalProgress[appId]?.progress ?? 0),
                    stageText: job.stageText,
                    isActive: true,
                    isFailed: false
                )
            }
        }
        if trackedRenewalJobs.isEmpty {
            isRenewingAll = false
        }
    }

    private func scheduleRenewalClear(appId: FlexibleID, jobId: FlexibleID) {
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(4))
            guard let self,
                  self.renewalProgress[appId]?.jobId == jobId,
                  self.renewalProgress[appId]?.isActive == false
            else { return }
            self.renewalProgress[appId] = nil
        }
    }

    private func beginRenewal(for app: AppItem, stageText: String) {
        renewalProgress[app.id] = RenewalProgress(
            jobId: nil, progress: 0.02, stageText: stageText,
            isActive: true, isFailed: false
        )
    }

    private func updateRenewal(
        for app: AppItem, progress: Double, stageText: String, jobId: FlexibleID? = nil
    ) {
        var current = renewalProgress[app.id]
            ?? RenewalProgress(jobId: jobId, progress: progress,
                               stageText: stageText, isActive: true, isFailed: false)
        current.progress = max(current.progress, progress)
        current.stageText = stageText
        current.isActive = true
        if let jobId { current.jobId = jobId }
        renewalProgress[app.id] = current
    }

    private func failRenewal(for app: AppItem, message: String) {
        var current = renewalProgress[app.id]
            ?? RenewalProgress(jobId: nil, progress: 0, stageText: "续签失败",
                               isActive: false, isFailed: true)
        current.isActive = false
        current.isFailed = true
        current.stageText = "续签失败"
        renewalProgress[app.id] = current
        errorMessage = "「\(app.displayName)」续签失败：\(message)"
        if let jobId = current.jobId {
            scheduleRenewalClear(appId: app.id, jobId: jobId)
        } else {
            Task { @MainActor [weak self] in
                try? await Task.sleep(for: .seconds(4))
                guard let self, self.renewalProgress[app.id]?.isActive == false else { return }
                self.renewalProgress[app.id] = nil
            }
        }
    }

    // MARK: - 续签

    /// 一键续签全部：先自动上报直连 IP，再入队，应用卡片上
    /// 走进度条（排队/阶段/百分比），失败弹窗提醒。
    /// 独立任务执行，切页/下拉取消界面任务不连带取消续签。
    // MARK: - 手机本地直连/回环安装续签

    /// 当前偏好模式下本地通道是否可用（完整握手真检测通过）。
    /// 显式模式只认那条，自动任一通即可，
    /// LocalInstaller 内部直连优先、回环兜底。
    private var localChannelAvailable: Bool {
        switch preferredMode ?? transportMode {
        case .direct: return directAvailable == true
        case .loopback: return loopbackAvailable == true
        case .auto, .unknown:
            return directAvailable == true || loopbackAvailable == true
        }
    }

    /// 等只签名任务到终态（轮询 overview），进度映射到续签卡
    /// 0.08…0.45。失败抛服务器中文原因，不假装签好。
    private func waitSignJob(
        jobId: FlexibleID, app: AppItem?,
        onProgress: (@MainActor (Double, String) -> Void)? = nil
    ) async throws {
        for _ in 0..<300 {
            let overview = try await api.overview()
            apply(overview)
            if let job = overview.jobs.first(where: { $0.id == jobId }) {
                onProgress?(job.progress ?? 0.1, job.stageText)
                if let app {
                    let fraction = 0.08 + 0.37 * (job.progress ?? 0.1)
                    updateRenewal(for: app, progress: min(fraction, 0.45),
                                  stageText: job.stageText, jobId: jobId)
                }
                if job.isFailed || job.isCancelled {
                    throw APIError.network(
                        job.detail.isEmpty ? "（服务器签名失败，请到队列页查看）"
                            : "（\(job.detail)）")
                }
                if job.isFinished { return }
            }
            try await Task.sleep(for: .seconds(2))
        }
        throw APIError.network("（服务器签名超时，请到队列页核对）")
    }

    /// 本地续签全链：服务器只签名 → 下载已签包 → 手机直连/
    /// 回环自己装 → 回写服务器剩余。任一步失败抛错，上层直接
    /// 如实标失败，不再回退服务器重试。
    private func performLocalRenew(_ app: AppItem) async throws {
        updateRenewal(for: app, progress: 0.05, stageText: "正在加入签名队列")
        let result = try await api.signRefreshApp(id: app.id)
        guard let jobId = result.jobId else {
            throw APIError.network("（服务器没有返回签名任务号）")
        }
        updateRenewal(for: app, progress: 0.08, stageText: "排队中", jobId: jobId)
        do {
        try await waitSignJob(jobId: jobId, app: app)
        updateRenewal(for: app, progress: 0.48, stageText: "正在下载已签安装包")
        let signedURL = try await api.downloadSignedIPA(jobId: jobId)
        defer { try? FileManager.default.removeItem(at: signedURL) }
        let mode = preferredMode ?? transportMode
        let channel = try await LocalInstaller(pairingStore: pairingStore)
            .install(ipaURL: signedURL, mode: mode) { [weak self] progress in
                Task { @MainActor in
                    self?.updateRenewal(
                        for: app,
                        progress: 0.5 + 0.48 * progress.fraction,
                        stageText: progress.stageText, jobId: jobId)
                }
            }
        _ = try? await api.reportLocalInstalled(id: app.id, jobId: jobId)
        if let overview = try? await api.overview() { apply(overview) }
        renewalProgress[app.id] = RenewalProgress(
            jobId: jobId, progress: 1,
            stageText: "续签完成（\(channel.displayName)）",
            isActive: false, isFailed: false)
        noticeMessage = "「\(app.displayName)」续签完成（手机\(channel.displayName)安装）。"
        scheduleRenewalClear(appId: app.id, jobId: jobId)
        } catch {
            _ = try? await api.reportLocalInstallFailed(
                id: app.id, jobId: jobId, error: error.localizedDescription)
            if let overview = try? await api.overview() { apply(overview) }
            throw error
        }
    }

    func refreshAll() async {
        let task = Task { @MainActor [weak self] in
            await self?.performRefreshAll()
        }
        await task.value
    }

    private func performRefreshAll() async {
        // 单个应用续签进行中时一键续全部禁用，不联动、不重复入队。
        guard !isRenewingAll, !hasActiveRenewals else { return }
        isRenewingAll = true
        errorMessage = nil
        defer {
            if trackedRenewalJobs.isEmpty { isRenewingAll = false }
        }
        do {
            if devices.isEmpty {
                let overview = try await api.overview()
                apply(overview)
            }
            let targets = apps.filter { $0.refreshEnabled }
            guard !targets.isEmpty else {
                noticeMessage = apps.isEmpty
                    ? "还没有可续签的应用。"
                    : "没有开自动续签的应用，未加入队列。"
                return
            }
            for app in targets {
                beginRenewal(for: app, stageText: "正在检测直连/回环通道")
            }
            // 入队前选路：自动时直连优先、直连不通回环兜底同步
            // 服务器、都不通保持自动走服务器不阻断；偏好不被改坏。
            await prepareChannel()
            // 本地通道真通（完整握手检测）：逐个走手机本地
            // 直连/回环续签，按钮全程转圈、每张卡片进度联动。
            // 此前一键续全部只走服务器，服务器连不进手机必然
            // 失败，按钮也不联动卡片。本地失败直接如实标失败，
            // 不再回退服务器重试（不管本机有没有 Tailscale 地址）。
            // 本地通道一开始就不可用时才走下面服务器入队，
            // 那是唯一路径、不是重试，保留。
            if localChannelAvailable {
                var failures: [String] = []
                var done = 0
                for app in targets {
                    do {
                        try await performLocalRenew(app)
                        done += 1
                    } catch {
                        if APIError.isCancellation(error) { throw error }
                        let message = "手机本地续签失败（\(error.localizedDescription)）。"
                        failures.append("「\(app.displayName)」：\(message)")
                        failRenewal(for: app, message: message)
                    }
                }
                if failures.isEmpty {
                    noticeMessage = "已续签 \(done) 个应用。"
                } else if done > 0 {
                    errorMessage = "续签完成 \(done) 个，失败 \(failures.count) 个。\(failures.joined(separator: "；"))"
                } else {
                    errorMessage = "一键续签失败：\(failures.joined(separator: "；"))"
                }
                return
            }
            for app in targets {
                updateRenewal(for: app, progress: 0.04, stageText: "正在上报直连 IP")
            }
            // 自动上报本机直连 IP（不用手填）；拿不到就整体失败提醒，
            // 不把空 IP 送去服务器再报格式不对。
            do {
                try await reportLocalIP(force: true)
            } catch {
                let message = (error as? LocalizedError)?.errorDescription
                    ?? "直连 IP 上报失败，请连同一 Wi-Fi 后重试。"
                for app in targets { failRenewal(for: app, message: message) }
                return
            }
            for app in targets {
                updateRenewal(for: app, progress: 0.05, stageText: "正在加入续签队列")
            }

            var queued = 0
            var failures: [String] = []
            let realDevices = devices.filter { !$0.isPairingOnly }
            if realDevices.isEmpty {
                for app in targets {
                    do {
                        let result = try await api.refreshApp(id: app.id)
                        queued += 1
                        if let jobId = result.jobId {
                            trackedRenewalJobs[jobId] = app.id
                            updateRenewal(for: app, progress: 0.08,
                                          stageText: "排队中", jobId: jobId)
                        }
                    } catch {
                        if !APIError.isCancellation(error) {
                            let message = (error as? LocalizedError)?.errorDescription ?? "入队失败"
                            failures.append("「\(app.displayName)」：\(message)")
                            failRenewal(for: app, message: message)
                        }
                    }
                }
            } else {
                for device in realDevices {
                    do {
                        let result = try await api.refreshDevice(id: device.id)
                        queued += result.queued ?? 0
                        // 先按返回的 jobIds 占位追踪，拉总览后
                        // syncRenewalProgressFromJobs 再对上应用；
                        // 对不上应用的 jobId 在下面按 appId 补映射。
                        for jobId in result.jobIds ?? [] {
                            if trackedRenewalJobs[jobId] == nil {
                                trackedRenewalJobs[jobId] = targets.first?.id ?? jobId
                            }
                        }
                    } catch {
                        if !APIError.isCancellation(error) {
                            failures.append(
                                (error as? LocalizedError)?.errorDescription ?? "入队失败"
                            )
                        }
                    }
                }
            }

            let overview = try await api.overview()
            // 整台续签的 jobId 先按任务的 appId 精确对上应用，
            // 再 apply 同步进度/终态（秒失败也能弹窗）。
            for job in overview.jobs where trackedRenewalJobs[job.id] != nil {
                if let appId = job.appId {
                    trackedRenewalJobs[job.id] = appId
                }
            }
            // 老服务端没回 jobIds 时，按进行中任务的 appId 补追踪。
            if trackedRenewalJobs.isEmpty {
                for job in overview.jobs where job.isActive {
                    if let appId = job.appId,
                       targets.contains(where: { $0.id == appId }) {
                        trackedRenewalJobs[job.id] = appId
                    }
                }
            }
            apply(overview)
            // 没对上任务的应用不能一直转圈：服务器跳过（未安装/
            // 未关联账号等）就如实标失败提醒。
            for app in targets
            where renewalProgress[app.id]?.isActive == true
                && !trackedRenewalJobs.values.contains(app.id) {
                if let job = jobs.first(where: { $0.appId == app.id && $0.isActive }) {
                    trackedRenewalJobs[job.id] = app.id
                    updateRenewal(for: app, progress: job.progress ?? 0.08,
                                  stageText: job.stageText, jobId: job.id)
                } else if queued > 0 {
                    failRenewal(
                        for: app,
                        message: "服务器跳过了这个应用（可能还没安装记录或未关联账号），请到队列页核对。"
                    )
                }
            }
            startJobPollingIfNeeded()

            if queued == 0 {
                for app in targets where renewalProgress[app.id]?.isActive == true {
                    failRenewal(
                        for: app,
                        message: failures.first ?? "没有应用加入续签队列，请到队列页核对。"
                    )
                }
                if failures.count > 1 {
                    errorMessage = "一键续签失败：\(failures.joined(separator: "；"))"
                }
            } else if !failures.isEmpty {
                errorMessage = "已加入续签队列 \(queued) 个，失败 \(failures.count) 个。\(failures.joined(separator: "；"))"
            } else {
                noticeMessage = "已把 \(queued) 个应用加入续签队列，进度看应用卡片。"
            }
        } catch {
            if APIError.isCancellation(error) { return }
            let message = (error as? LocalizedError)?.errorDescription ?? "续签失败，请稍后再试。"
            let active = apps.filter { renewalProgress[$0.id]?.isActive == true }
            if active.isEmpty {
                errorMessage = "一键续签失败：\(message)"
            } else {
                for app in active { failRenewal(for: app, message: message) }
            }
        }
    }

    /// 单个应用续签：自动上报直连 IP → 入队 → 卡片进度条跟
    /// 服务端任务到终态，失败弹窗。独立任务执行不被界面取消。
    func refreshApp(_ app: AppItem) async {
        let task = Task { @MainActor [weak self] in
            await self?.performRefreshApp(app)
        }
        await task.value
    }

    private func performRefreshApp(_ app: AppItem) async {
        guard !isRenewingAll, renewalProgress[app.id]?.isActive != true else { return }
        errorMessage = nil
        beginRenewal(for: app, stageText: "正在检测直连/回环通道")
        do {
            // 入队前选路：自动时直连优先、回环兜底、都不通
            // 保持自动走服务器不阻断；偏好模式不被兜底改坏。
            await prepareChannel()
            // 本地通道通：手机自己直连/回环装，服务器只签名，
            // 不用上报 IP 等服务器连进来。本地失败直接如实报
            // 失败，不再回退服务器重试、不假成功。本地通道
            // 一开始就不可用时才走下面服务器入队（唯一路径）。
            if localChannelAvailable {
                do {
                    try await performLocalRenew(app)
                    return
                } catch {
                    if APIError.isCancellation(error) { throw error }
                    failRenewal(
                        for: app,
                        message: "手机本地续签失败（\(error.localizedDescription)）。")
                    return
                }
            }
            updateRenewal(for: app, progress: 0.04, stageText: "正在上报直连 IP")
            try await reportLocalIP(deviceId: app.deviceId, force: true)
            updateRenewal(for: app, progress: 0.05, stageText: "正在加入续签队列")
            let result = try await api.refreshApp(id: app.id)
            if let jobId = result.jobId {
                trackedRenewalJobs[jobId] = app.id
                updateRenewal(for: app, progress: 0.08, stageText: "排队中", jobId: jobId)
            } else {
                updateRenewal(for: app, progress: 0.08, stageText: "排队中")
            }
            // 立刻拉一次总览：任务可能已经秒失败，apply 会靠
            // 追踪的 jobId 弹窗，不会只剩一句已入队。
            let overview = try await api.overview()
            if trackedRenewalJobs.isEmpty {
                for job in overview.jobs where job.isActive && job.appId == app.id {
                    trackedRenewalJobs[job.id] = app.id
                }
            }
            apply(overview)
            startJobPollingIfNeeded()
            if renewalProgress[app.id]?.isActive == true {
                noticeMessage = (result.alreadyQueued == true)
                    ? "「\(app.displayName)」已经在续签队列里了，进度看应用卡片。"
                    : "「\(app.displayName)」已加入续签队列，进度看应用卡片。"
            }
        } catch {
            if APIError.isCancellation(error) {
                renewalProgress[app.id] = nil
                return
            }
            let message = (error as? LocalizedError)?.errorDescription
                ?? "续签失败，请稍后再试。"
            failRenewal(for: app, message: message)
        }
    }

    /// 开关单个应用的自动续签。先本地翻转、失败回滚，避免界面等网络。
    func toggleAuto(_ app: AppItem) async {
        let target = !app.refreshEnabled
        if let index = apps.firstIndex(where: { $0.id == app.id }) {
            apps[index].refreshEnabled = target
        }
        await run {
            _ = try await self.api.setRefreshEnabled(appId: app.id, enabled: target)
            self.noticeMessage = target
                ? "「\(app.displayName)」已开启自动续签。"
                : "「\(app.displayName)」已关闭自动续签。"
        } onError: {
            if let index = self.apps.firstIndex(where: { $0.id == app.id }) {
                self.apps[index].refreshEnabled = app.refreshEnabled
            }
        }
    }

    // MARK: - 通道检测与选路（直连 lockdown / 回环 minimuxer）

    /// 记录服务器当前实际模式。本机还没选过偏好时，展示模式
    /// 先跟服务器走；已有本地偏好时不覆盖——自动兜底同步的
    /// 回环只是服务器单次状态，不能把用户选的自动改掉。
    private func noteServerTransportMode(_ mode: TransportMode) {
        serverTransportMode = mode
        if preferredMode == nil {
            transportMode = mode
        }
    }

    private func savePreferredMode(_ mode: TransportMode?) {
        preferredMode = mode
        if let mode {
            UserDefaults.standard.set(mode.rawValue, forKey: Self.preferredModeDefaultsKey)
        } else {
            UserDefaults.standard.removeObject(forKey: Self.preferredModeDefaultsKey)
        }
    }

    /// 并发检测两条通道：直连走 lockdown QueryType 握手，
    /// 回环走 usbmux 真检测到 lockdown。
    /// 检测完按偏好模式选当前通道如实展示；只检测不改服务器模式，
    /// 真正同步在续签/安装入队前的 prepareChannel 做。
    /// 重复调用合并到同一次检测。
    func checkChannels() async {
        if let channelCheckTask {
            await channelCheckTask.value
            return
        }
        let task = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.performCheckChannels()
        }
        channelCheckTask = task
        await task.value
        if channelCheckTask == task { channelCheckTask = nil }
    }

    private func performCheckChannels() async {
        isCheckingChannels = true
        defer { isCheckingChannels = false }
        let result = await transport.probeBoth(timeout: 3)
        directAvailable = result.direct
        loopbackAvailable = result.loopback
        lastChannelCheck = Date()
        updateCurrentChannelText()
    }

    /// 按偏好模式 + 最近检测结果选当前通道文案，不假成功：
    /// 自动时直连优先、回环兜底、都不通显示服务器通道；
    /// 显式直连/回环检测不通也如实标注，仍尊重用户模式。
    private func updateCurrentChannelText() {
        let mode = preferredMode ?? transportMode
        switch mode {
        case .direct:
            switch directAvailable {
            case .some(true):
                currentChannelText = "直连通道"
            case .some(false):
                currentChannelText = "直连通道（检测不通，仍按直连模式尝试）"
            case .none:
                currentChannelText = "直连通道（尚未检测）"
            }
        case .loopback:
            switch loopbackAvailable {
            case .some(true):
                currentChannelText = "回环通道"
            case .some(false):
                currentChannelText = "回环通道（检测不通，仍按回环模式尝试）"
            case .none:
                currentChannelText = "回环通道（尚未检测）"
            }
        case .auto:
            if directAvailable == true {
                currentChannelText = "直连通道（自动选择）"
            } else if loopbackAvailable == true {
                currentChannelText = "回环通道（自动兜底）"
            } else if directAvailable == false && loopbackAvailable == false {
                currentChannelText = "服务器通道（直连与回环均不通，保持自动由服务器尝试）"
            } else {
                currentChannelText = "自动（尚未检测通道）"
            }
        case .unknown(let value):
            currentChannelText = "服务器通道（服务器模式未知：\(value)）"
        }
    }

    /// 把服务器模式同步成目标模式；服务器已是该模式不重复发请求。
    /// 返回是否真同步到位，失败不假装已切换。
    private func syncServerTransport(_ mode: TransportMode) async -> Bool {
        if serverTransportMode == mode { return true }
        do {
            _ = try await api.setTransport(mode: mode)
            serverTransportMode = mode
            return true
        } catch {
            return false
        }
    }

    /// 续签/安装入队前选路：先并发探两条通道，再按偏好模式决定
    /// 服务器走哪条。只同步服务器模式，永不改本地偏好，
    /// 所以自动兜底走回环后下次仍先探直连。
    /// - 自动 + 直连通：走直连；服务器若还停在上次兜底的回环，
    ///   同步回自动（直连优先），同步失败如实标注服务器仍为回环。
    /// - 自动 + 直连不通 + 回环通：同步服务器 transport=loopback 兜底；
    ///   同步失败不阻断入队，但通道文案如实说明没同步上。
    /// - 自动 + 都不通：保持自动走服务器，不阻断入队；
    ///   服务器若停在回环，同步回自动。
    /// - 显式直连/回环：尊重模式，服务器不一致时同步过去，
    ///   检测不通也不擅自换通道。
    /// - 未知模式：不改服务器，交给服务器按原模式处理。
    func prepareChannel() async {
        // 从没在本机选过模式时，先把当前展示模式（来自服务器）
        // 固化成本地偏好再选路。否则自动兜底同步回环后，
        // 下一次 overview 会把展示模式带成回环、再也回不到自动。
        if preferredMode == nil {
            switch transportMode {
            case .direct, .loopback, .auto:
                savePreferredMode(transportMode)
            case .unknown:
                break
            }
        }
        await checkChannels()
        let mode = preferredMode ?? transportMode
        switch mode {
        case .direct, .loopback:
            if await syncServerTransport(mode) {
                updateCurrentChannelText()
            } else {
                currentChannelText =
                    "\(mode.displayName)通道（同步服务器模式失败，服务器仍为\(serverTransportMode?.displayName ?? "未知模式")，仍按\(mode.displayName)模式入队）"
            }
        case .auto:
            if directAvailable == true {
                if serverTransportMode != .auto, serverTransportMode != .direct {
                    if await syncServerTransport(.auto) {
                        updateCurrentChannelText()
                    } else {
                        currentChannelText =
                            "直连可用，但同步服务器回自动失败，服务器仍为\(serverTransportMode?.displayName ?? "未知模式")"
                    }
                } else {
                    updateCurrentChannelText()
                }
            } else if loopbackAvailable == true {
                if await syncServerTransport(.loopback) {
                    updateCurrentChannelText()
                } else {
                    currentChannelText =
                        "回环可用，但同步服务器走回环失败，服务器仍为\(serverTransportMode?.displayName ?? "未知模式")，仍按自动入队"
                }
            } else {
                // 都不通：保持自动走服务器，不阻断入队。
                if serverTransportMode != .auto {
                    _ = await syncServerTransport(.auto)
                }
                updateCurrentChannelText()
            }
        case .unknown:
            updateCurrentChannelText()
        }
    }

    // MARK: - 传输模式

    /// 用户在设置页选模式：记成本地偏好并同步服务器；
    /// 同步失败回滚偏好与展示模式，不假装已切换。
    func setTransportMode(_ mode: TransportMode) async {
        let previousMode = transportMode
        let previousPreferred = preferredMode
        transportMode = mode
        savePreferredMode(mode)
        await run {
            _ = try await self.api.setTransport(mode: mode)
            self.serverTransportMode = mode
            self.updateCurrentChannelText()
            self.noticeMessage = "传输模式已切换为\(mode.displayName)。"
        } onError: {
            self.transportMode = previousMode
            self.savePreferredMode(previousPreferred)
            self.updateCurrentChannelText()
        }
    }

    // MARK: - 检查更新 / 手机自更新

    private static let lastSilentUpdateCheckKey = "sidebridge.lastSilentUpdateCheckAt"
    private static let dismissedUpdateBuildKey = "sidebridge.dismissedUpdateBuild"

    /// 检查手机端新版：只查 GitHub 发布（nightly-redo）的版本号，
    /// 与本机版本号比（旧格式发布说明没版本号时退回内部构建标识，
    /// 见 SelfUpdater.compareToLocal）。界面只显示版本号。
    /// 服务器版本与手机版无关，不再查服务器，免得把服务端版本
    /// 误当手机更新。拉不到就如实报错，不假报“已是最新版”。
    /// - silent=true：打开软件时静默查，半小时内不重复查；
    ///   查到新版且这一版没被点过“以后再说”才弹提示，
    ///   查不到/失败不打扰。
    func checkUpdate(silent: Bool = false) async {
        guard !isCheckingUpdate, !isSelfUpdating else { return }
        if silent {
            let last = UserDefaults.standard.double(forKey: Self.lastSilentUpdateCheckKey)
            guard Date().timeIntervalSince1970 - last >= 30 * 60 else { return }
            UserDefaults.standard.set(
                Date().timeIntervalSince1970, forKey: Self.lastSilentUpdateCheckKey)
        }
        isCheckingUpdate = true
        defer { isCheckingUpdate = false }
        do {
            let latest = try await SelfUpdater.fetchLatest()
            let localVersion = SelfUpdater.localVersion
            switch SelfUpdater.compareToLocal(latest) {
            case .orderedDescending:
                availableUpdate = latest
                // 旧格式发布说明没有版本号时不编一个出来。
                let found = latest.version.map { version in
                    "发现新版 \(version)"
                        + (localVersion.isEmpty ? "。" : "（本机 \(localVersion)）。")
                } ?? "发现新版。"
                updateMessage = found
                    + "点「下载并安装新版」就能在手机上更新，不用电脑。"
                // “以后再说”按内部构建标识记（每版唯一、单调递增），
                // 只存本机不显示；下一版构建标识不同，照常弹。
                if silent,
                   UserDefaults.standard.integer(forKey: Self.dismissedUpdateBuildKey)
                    != latest.build {
                    updatePrompt = latest
                }
            case .orderedSame:
                availableUpdate = nil
                updateMessage = localVersion.isEmpty
                    ? "已是最新版。"
                    : "已是最新版（\(localVersion)）。"
            case .orderedAscending:
                availableUpdate = nil
                if let version = latest.version, !localVersion.isEmpty {
                    updateMessage = "本机版本 \(localVersion) 比发布版本 \(version) 还新，"
                        + "不用更新。"
                } else {
                    updateMessage = "本机版本比发布里的还新，不用更新。"
                }
            }
        } catch {
            if APIError.isCancellation(error) { return }
            let message = (error as? LocalizedError)?.errorDescription
                ?? "检查更新失败，请稍后再试。"
            updateMessage = message
            if !silent {
                errorMessage = message
            }
        }
    }

    /// 静默提示点“以后再说”：这一版不再弹，下一版照常弹。
    func dismissUpdatePrompt() {
        if let prompt = updatePrompt {
            UserDefaults.standard.set(
                prompt.build, forKey: Self.dismissedUpdateBuildKey)
        }
        updatePrompt = nil
    }

    /// 在手机上更新到新版，全程不用电脑：
    /// 下载新版包（校验大小/sha256）→ 上传服务器只签名并存下新包
    /// （下次续签用的就是新包，不会降回旧版）→ 下载已签包 →
    /// 手机直连/回环覆盖安装自己 → 回写服务器。
    /// 直连/回环没通就如实停下说明，不退回服务器入站安装
    /// （服务器连不进手机局域网，注定失败）；失败保留当前版本。
    func installSelfUpdate() async {
        guard !isSelfUpdating else { return }
        guard let info = availableUpdate else {
            errorMessage = "还没查到新版，请先点「检查更新」。"
            return
        }
        guard !isUploadingIPA, !hasActiveRenewals else {
            errorMessage = "有安装/续签正在进行，等它完成再更新。"
            return
        }
        updatePrompt = nil
        isSelfUpdating = true
        isUploadingIPA = true
        selfUpdateProgress = 0.02
        selfUpdateStage = "正在检测直连/回环通道"
        errorMessage = nil
        defer {
            isSelfUpdating = false
            isUploadingIPA = false
        }
        do {
            if devices.isEmpty {
                let overview = try await api.overview()
                apply(overview)
            }
            guard let device = ownDevice, !device.isPairingOnly else {
                throw APIError.invalidIPA(
                    "还没拿到本机设备记录，请先下拉刷新再更新。")
            }
            await prepareChannel()
            guard localChannelAvailable else {
                throw APIError.invalidIPA(
                    "直连/回环还没通，手机自己装不了新版。先连同一 Wi-Fi，"
                    + "并确认电脑上已勾「在 Wi-Fi 上显示此 iPhone」；"
                    + "通了再点更新。没有退回服务器安装，服务器连不进手机。")
            }
            selfUpdateStage = "正在下载新版"
            let unsignedURL = try await SelfUpdater.download(info) { [weak self] value in
                Task { @MainActor in
                    guard let self, self.isSelfUpdating else { return }
                    self.selfUpdateProgress = max(
                        self.selfUpdateProgress, 0.02 + 0.23 * value)
                }
            }
            defer { try? FileManager.default.removeItem(at: unsignedURL) }

            selfUpdateStage = "正在上传服务器签名"
            selfUpdateProgress = max(selfUpdateProgress, 0.25)
            let signResult = try await api.installIPA(
                deviceId: device.id, fileURL: unsignedURL,
                store: true, signOnly: true,
                onProgress: { [weak self] value in
                    Task { @MainActor in
                        guard let self, self.isSelfUpdating else { return }
                        self.selfUpdateProgress = max(
                            self.selfUpdateProgress, 0.25 + 0.15 * value)
                    }
                })
            guard let jobId = signResult.jobId else {
                throw APIError.invalidIPA("服务器没有返回签名任务号，更新未开始，请重试。")
            }
            lastInstallJobId = jobId
            selfUpdateStage = "正在签名"
            try await waitSignJob(jobId: jobId, app: nil) { [weak self] fraction, stage in
                guard let self, self.isSelfUpdating else { return }
                self.selfUpdateProgress = max(
                    self.selfUpdateProgress, 0.4 + 0.2 * fraction)
                self.selfUpdateStage = stage.isEmpty ? "正在签名" : stage
            }

            selfUpdateStage = "正在下载已签安装包"
            selfUpdateProgress = max(selfUpdateProgress, 0.62)
            let signedURL = try await api.downloadSignedIPA(jobId: jobId)
            defer { try? FileManager.default.removeItem(at: signedURL) }

            let mode = preferredMode ?? transportMode
            do {
                let channel = try await LocalInstaller(pairingStore: pairingStore)
                    .install(ipaURL: signedURL, mode: mode) { [weak self] progress in
                        Task { @MainActor in
                            guard let self, self.isSelfUpdating else { return }
                            self.selfUpdateProgress = max(
                                self.selfUpdateProgress,
                                0.65 + 0.33 * progress.fraction)
                            self.selfUpdateStage = progress.stageText
                        }
                    }
                if let appId = signResult.appId {
                    _ = try? await api.reportLocalInstalled(id: appId, jobId: jobId)
                }
                if let overview = try? await api.overview() { apply(overview) }
                selfUpdateProgress = 1
                selfUpdateStage = "更新完成（手机\(channel.displayName)安装），重新打开就是新版。"
                availableUpdate = nil
                if let version = info.version {
                    updateMessage = "已更新到 \(version)，重新打开软件就是新版。"
                    noticeMessage = "SideBridge 已更新到 \(version)。"
                } else {
                    updateMessage = "已更新到新版，重新打开软件就是新版。"
                    noticeMessage = "SideBridge 已更新到新版。"
                }
            } catch {
                if let appId = signResult.appId {
                    _ = try? await api.reportLocalInstallFailed(
                        id: appId, jobId: jobId,
                        error: error.localizedDescription)
                }
                throw error
            }
        } catch {
            if APIError.isCancellation(error) {
                selfUpdateStage = nil
                return
            }
            let message = (error as? LocalizedError)?.errorDescription
                ?? "更新失败，请稍后再试。"
            selfUpdateStage = "更新失败，当前版本还能继续用。"
            errorMessage = "更新失败：\(message) 当前版本还能继续用。"
        }
    }

    /// 逐段数字比较版本号，如 "0.6.21" > "0.6.9"；非数字段按 0 处理。
    static func compareVersion(_ lhs: String, _ rhs: String) -> ComparisonResult {
        let left = lhs.split(separator: ".").map { Int($0.filter(\.isNumber)) ?? 0 }
        let right = rhs.split(separator: ".").map { Int($0.filter(\.isNumber)) ?? 0 }
        for index in 0..<max(left.count, right.count) {
            let l = index < left.count ? left[index] : 0
            let r = index < right.count ? right[index] : 0
            if l != r { return l > r ? .orderedDescending : .orderedAscending }
        }
        return .orderedSame
    }

    // MARK: - 登录（界面层调用，密码不落盘；设备令牌只由配对注入自动保存，无手填入口）

    // MARK: - 应用/队列/账号/证书管理

    /// 删应用：管理员密码复核走服务器真删除，成功才刷新列表并取消到期通知。
    @discardableResult
    func deleteApp(_ app: AppItem, adminPassword: String) async -> Bool {
        do {
            _ = try await api.deleteApp(id: app.id, adminPassword: adminPassword)
            ExpiryNotifications.cancel(appId: app.id)
            apps.removeAll { $0.id == app.id }
            noticeMessage = "「\(app.displayName)」已删除。"
            if let overview = try? await api.overview() { apply(overview) }
            return true
        } catch {
            if !APIError.isCancellation(error) {
                errorMessage = (error as? LocalizedError)?.errorDescription
                    ?? "删除失败，请稍后再试。"
            }
            return false
        }
    }

    /// 停用/启用应用（腾免费名额，数据保留）。
    func setAppActive(_ app: AppItem, active: Bool) async {
        await run {
            _ = try await self.api.setAppActive(id: app.id, active: active)
            if let index = self.apps.firstIndex(where: { $0.id == app.id }) {
                self.apps[index].active = active
            }
            self.noticeMessage = active
                ? "「\(app.displayName)」已启用。"
                : "「\(app.displayName)」已停用，名额已腾出，数据保留。"
            if let overview = try? await self.api.overview() { self.apply(overview) }
        }
    }

    /// 取消未完成任务 / 删除已结束任务记录，成功刷新队列。
    func cancelJob(_ job: JobItem) async {
        await run {
            _ = try await self.api.cancelJob(id: job.id)
            self.noticeMessage = "已请求取消「\(job.title)」，任务会在检查点停下。"
            if let overview = try? await self.api.overview() { self.apply(overview) }
            self.startJobPollingIfNeeded()
        }
    }

    func deleteJob(_ job: JobItem) async {
        await run {
            _ = try await self.api.deleteJob(id: job.id)
            self.jobs.removeAll { $0.id == job.id }
            self.noticeMessage = "任务记录已删除。"
            if let overview = try? await self.api.overview() { self.apply(overview) }
        }
    }

    /// 拉证书明细（管理页打开时调用）。
    func loadCertificates() async {
        await run {
            let result = try await self.api.certificates()
            self.certificates = result.certificates
            self.certCountValue = result.certCount ?? result.certificates.count
            self.certLimitValue = result.certLimit
        }
    }

    @discardableResult
    func deleteCertificate(_ cert: CertificateItem, adminPassword: String) async -> Bool {
        guard let serial = cert.serialNumber, !serial.isEmpty else {
            errorMessage = "这张证书服务器没给序列号，没法在手机上删，请用签名助手处理。"
            return false
        }
        do {
            _ = try await api.deleteCertificate(
                serialNumber: serial, adminPassword: adminPassword)
            noticeMessage = "证书已删除，名额已腾出。"
            await loadCertificates()
            if let overview = try? await api.overview() { apply(overview) }
            return true
        } catch {
            if !APIError.isCancellation(error) {
                errorMessage = (error as? LocalizedError)?.errorDescription
                    ?? "删除证书失败，请稍后再试。"
            }
            return false
        }
    }

    func setPrimaryAccount(_ account: AccountItem) async {
        await run {
            _ = try await self.api.setPrimaryAccount(id: account.id)
            self.noticeMessage = "已切换主 ID。"
            if let overview = try? await self.api.overview() { self.apply(overview) }
        }
    }

    @discardableResult
    func deleteAccount(_ account: AccountItem, adminPassword: String) async -> Bool {
        do {
            _ = try await api.deleteAccount(id: account.id, adminPassword: adminPassword)
            noticeMessage = "账号已删除。"
            if let overview = try? await api.overview() { apply(overview) }
            return true
        } catch {
            if !APIError.isCancellation(error) {
                errorMessage = (error as? LocalizedError)?.errorDescription
                    ?? "删除账号失败，请稍后再试。"
            }
            return false
        }
    }

    /// 引导页分步检测结果（服务器/令牌/配对），全中文下一步。
    var guideSteps: [(title: String, ok: Bool, detail: String)] {
        let serverOK = status != nil
        let tokenOK = hasToken
        pairingStore.refresh()
        let pairingOK = pairingStore.isReady
        return [
            ("服务器连接", serverOK,
             serverOK ? "已连上服务器。"
                : "还没连上。先确认手机能上网，再点重新检测；一直连不上可能是服务器没开或地址不对。"),
            ("设备令牌", tokenOK,
             tokenOK ? "令牌已保存，不用手填。"
                : "还没完成配对注入。连电脑打开签名助手，用快捷安装/添加设备补一次，令牌会自动存好。"),
            ("配对文件", pairingOK,
             pairingOK ? "配对文件齐全，直连/回环可用。"
                : "配对文件不全。连电脑打开签名助手重新添加这台设备，配对会自动注入手机。"),
        ]
    }

    /// 管理员密码临时解锁：POST /helper/api/login 换临时令牌（服务端定版）。
    ///
    /// 返回是否真解锁成功，界面据此决定关弹窗还是留在原地报错，不假成功。
    /// 解锁成功后顺带刷新总览；刷新失败不推翻已成功的解锁。
    /// 失败原因写入 `errorMessage`（全中文），密码不落盘。
    @discardableResult
    func login(adminPassword: String) async -> Bool {
        guard !adminPassword.isEmpty else {
            errorMessage = "请输入管理员密码。"
            return false
        }
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            _ = try await api.login(adminPassword: adminPassword)
            isAdminUnlocked = true
            if let overview = try? await api.overview() {
                apply(overview)
            }
            // apply 可能把 noticeMessage 换成服务端通知，解锁提示最后再写一次。
            noticeMessage = "管理员功能已临时解锁。"
            return true
        } catch {
            isAdminUnlocked = false
            errorMessage = (error as? LocalizedError)?.errorDescription
                ?? "解锁失败，请检查密码后重试。"
            return false
        }
    }

    /// 重新锁定管理功能：清掉本机保存的管理员临时令牌，设备令牌不动。
    func lockAdmin() {
        stopJobPolling()
        api.clearAdminTempToken()
        isAdminUnlocked = false
        noticeMessage = "管理功能已重新锁定。"
    }

    /// 服务端撤销临时令牌后锁定；撤销失败如实报错且不假装已撤销，
    /// 本机令牌保留，用户可重试或用 lockAdmin 只锁本机。
    @discardableResult
    func logout() async -> Bool {
        do {
            try await api.logout()
            stopJobPolling()
            isAdminUnlocked = false
            noticeMessage = "已退出登录，临时令牌已在服务器撤销。"
            return true
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription
                ?? "退出登录失败，令牌可能还没撤销，请重试。"
            return false
        }
    }

    // MARK: - 统一加载/报错

    private func run(
        _ work: @escaping () async throws -> Void,
        onError: (() -> Void)? = nil
    ) async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            // 独立任务执行：界面任务被取消（下拉收起/切页）不连带
            // 取消已发出的请求，免得误报连不上服务器。
            let task = Task { @MainActor in try await work() }
            try await task.value
        } catch {
            if APIError.isCancellation(error) { return }
            onError?()
            let message = (error as? LocalizedError)?.errorDescription
                ?? "操作失败，请稍后再试。"
            lastOverviewError = message
            errorMessage = message
        }
    }
}
