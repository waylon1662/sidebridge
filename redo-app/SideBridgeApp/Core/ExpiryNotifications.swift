import Foundation
import UserNotifications

/// 应用到期本地通知。
///
/// 每个应用最多两条：到期前一天一条、到期当天一条，统一在当天
/// 上午 10:00（本机时区）提醒。触发时刻固定，所以重复调用
/// `schedule`（如每次刷新总览后）只会以相同 identifier 覆盖重排，
/// 不会重复弹窗、不会刷屏。
///
/// - identifier 形如 `sidebridge.expiry.<appId>.dayBefore` /
///   `sidebridge.expiry.<appId>.dayOf`，带应用 id，可单独取消。
/// - 已过期应用只排当天一条（还没过当天 10:00 才排），
///   过期超过一天的不再提醒，不排过去时间、也不天天 nag。
/// - 通知权限只在首次真正有通知要排时请求一次；被拒后记在
///   UserDefaults 里，不再反复弹。用户日后在系统设置里打开通知，
///   下次 `schedule` 会正常排上（权限状态以系统为准）。
enum ExpiryNotifications {
    /// 每天提醒时刻（本机时区）。到期前一天与当天共用同一时刻。
    private static let reminderHour = 10
    private static let reminderMinute = 0

    private static let identifierPrefix = "sidebridge.expiry."
    /// 是否已经请求过通知权限。只防反复弹窗，不代表用户同意与否。
    private static let requestedAuthorizationKey =
        "sidebridge.expiryNotifications.requestedAuthorization"
    /// 本模块排过的所有 identifier 登记表。`cancelAll` 是同步 API，
    /// 没法先异步枚举系统待发通知，靠这份登记表精确只删自己的，
    /// 不误伤以后其他功能排的通知。
    private static let registryKey =
        "sidebridge.expiryNotifications.scheduledIdentifiers"
    private static let registryLock = NSLock()

    // MARK: - 对外 API

    /// 按当前应用列表重排到期通知。
    ///
    /// 每个传入应用先清掉它旧的两条通知（待发 + 已送达），再按
    /// 最新到期时间排新的——续签后到期时间变了，旧提醒不会残留。
    /// `expiresDate` 可能由 `remainingSecs` 推导（每次访问都以
    /// 当前时刻为基准），所以每个应用只取一次值算完整套提醒，
    /// 避免两条通知基准时刻不一致。
    ///
    /// 注意：只处理传入的应用。应用被删除时请另行调用
    /// `cancel(appId:)`，或在确认不再需要任何到期提醒时
    /// 调用 `cancelAll()`。
    static func schedule(apps: [AppItem]) async {
        // 同一应用重复传入时只保留最后一份，避免互相覆盖。
        var byId: [FlexibleID: AppItem] = [:]
        var order: [FlexibleID] = []
        for app in apps {
            if byId[app.id] == nil { order.append(app.id) }
            byId[app.id] = app
        }
        let uniqueApps = order.compactMap { byId[$0] }

        let center = UNUserNotificationCenter.current()
        let oldIdentifiers = uniqueApps.flatMap { identifiers(for: $0.id) }
        if !oldIdentifiers.isEmpty {
            center.removePendingNotificationRequests(withIdentifiers: oldIdentifiers)
            center.removeDeliveredNotifications(withIdentifiers: oldIdentifiers)
            updateRegistry(remove: oldIdentifiers)
        }

        let now = Date()
        let calendar = Calendar.current
        let planned = uniqueApps.flatMap {
            plan(for: $0, now: now, calendar: calendar)
        }
        // 没有任何要排的通知（到期时间未知 / 提醒时刻都已过）时
        // 不请求权限，不为用不上的功能弹窗。
        guard !planned.isEmpty else { return }
        guard await ensureAuthorization(center: center) else { return }

        for item in planned {
            let content = UNMutableNotificationContent()
            content.title = item.title
            content.body = item.body
            content.sound = .default
            content.threadIdentifier = "sidebridge.expiry"
            content.userInfo = ["appId": item.appId.value]

            let components = calendar.dateComponents(
                [.year, .month, .day, .hour, .minute],
                from: item.fireDate
            )
            let trigger = UNCalendarNotificationTrigger(
                dateMatching: components,
                repeats: false
            )
            let request = UNNotificationRequest(
                identifier: item.identifier,
                content: content,
                trigger: trigger
            )
            do {
                try await center.add(request)
                updateRegistry(insert: [item.identifier])
            } catch {
                // 单条排失败不影响其他应用，下次 schedule 会再试。
                continue
            }
        }
    }

    /// 取消某个应用的到期通知（待发 + 已送达），如应用被删除时。
    static func cancel(appId: FlexibleID) {
        let ids = identifiers(for: appId)
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: ids)
        center.removeDeliveredNotifications(withIdentifiers: ids)
        updateRegistry(remove: ids)
    }

    /// 取消本模块排过的所有到期通知（待发 + 已送达）。
    /// 只删登记表里的 identifier，不动其他功能的通知。
    static func cancelAll() {
        let ids = registeredIdentifiers()
        guard !ids.isEmpty else { return }
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: ids)
        center.removeDeliveredNotifications(withIdentifiers: ids)
        updateRegistry(remove: ids)
    }

    // MARK: - 排期计算

    private struct PlannedNotification {
        let identifier: String
        let appId: FlexibleID
        let title: String
        let body: String
        let fireDate: Date
    }

    private static func identifiers(for appId: FlexibleID) -> [String] {
        [
            identifierPrefix + appId.value + ".dayBefore",
            identifierPrefix + appId.value + ".dayOf",
        ]
    }

    /// 算一个应用要排的通知。提醒时刻已过的直接跳过，不补发、
    /// 不改成「立即通知」——固定时刻保证重复 schedule 不刷屏。
    private static func plan(
        for app: AppItem,
        now: Date,
        calendar: Calendar
    ) -> [PlannedNotification] {
        // 只取一次：remainingSecs 推导的到期时间每次访问都会漂移。
        guard let expiry = app.expiresDate else { return [] }
        let name = app.displayName.isEmpty ? "未命名应用" : app.displayName
        let expiryText = dateText(expiry)
        let expired = app.isExpired || expiry <= now

        let expiryDay = calendar.startOfDay(for: expiry)
        func fireDate(on day: Date) -> Date? {
            calendar.date(
                bySettingHour: reminderHour,
                minute: reminderMinute,
                second: 0,
                of: day
            )
        }

        var result: [PlannedNotification] = []

        if !expired,
           let dayBefore = calendar.date(byAdding: .day, value: -1, to: expiryDay),
           let fire = fireDate(on: dayBefore),
           fire > now {
            let hoursLeft = max(
                1,
                Int((expiry.timeIntervalSince(fire) / 3600).rounded())
            )
            result.append(PlannedNotification(
                identifier: identifierPrefix + app.id.value + ".dayBefore",
                appId: app.id,
                title: "「\(name)」明天到期",
                body: "「\(name)」将于明天 \(expiryText) 到期，还剩约 \(hoursLeft) 小时。打开 SideBridge 续签，避免到期后打不开。",
                fireDate: fire
            ))
        }

        // 当天一条：未过期时是到期日提醒；已过期时只在过期当天
        // 且还没过提醒时刻才排，过期更久的不再打扰。
        if let fire = fireDate(on: expiryDay), fire > now {
            if expired {
                result.append(PlannedNotification(
                    identifier: identifierPrefix + app.id.value + ".dayOf",
                    appId: app.id,
                    title: "「\(name)」已到期",
                    body: "「\(name)」已于 \(expiryText) 到期，现在可能打不开。打开 SideBridge 续签后即可恢复使用。",
                    fireDate: fire
                ))
            } else {
                // 到期时刻可能早于当天 10:00，送达时可能已经过期，
                // 文案两种情况都成立，不写死「还剩几小时」。
                result.append(PlannedNotification(
                    identifier: identifierPrefix + app.id.value + ".dayOf",
                    appId: app.id,
                    title: "「\(name)」今天到期",
                    body: "「\(name)」今天 \(expiryText) 到期。打开 SideBridge 续签；如果已经到期，续签后即可恢复使用。",
                    fireDate: fire
                ))
            }
        }

        return result
    }

    private static func dateText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "zh_CN")
        formatter.dateFormat = "M月d日 HH:mm"
        return formatter.string(from: date)
    }

    // MARK: - 权限

    /// 确认通知权限可用。首次（系统未决定且本机没请求过）才弹
    /// 系统授权框；被拒后记下已请求，之后直接返回 false 不再弹。
    private static func ensureAuthorization(
        center: UNUserNotificationCenter
    ) async -> Bool {
        let settings = await center.notificationSettings()
        switch settings.authorizationStatus {
        case .authorized, .provisional, .ephemeral:
            return true
        case .notDetermined:
            let defaults = UserDefaults.standard
            guard !defaults.bool(forKey: requestedAuthorizationKey) else {
                return false
            }
            let granted = (try? await center.requestAuthorization(
                options: [.alert, .sound]
            )) ?? false
            // 请求真正完成后再记：中途杀掉应用没答复的，
            // 下次还能正常请求；已拒绝的则永不反复弹。
            defaults.set(true, forKey: requestedAuthorizationKey)
            return granted
        case .denied:
            return false
        @unknown default:
            return false
        }
    }

    // MARK: - identifier 登记表

    private static func registeredIdentifiers() -> [String] {
        registryLock.lock()
        defer { registryLock.unlock() }
        return UserDefaults.standard.stringArray(forKey: registryKey) ?? []
    }

    private static func updateRegistry(
        insert: [String] = [],
        remove: [String] = []
    ) {
        registryLock.lock()
        defer { registryLock.unlock() }
        var set = Set(UserDefaults.standard.stringArray(forKey: registryKey) ?? [])
        set.formUnion(insert)
        set.subtract(remove)
        UserDefaults.standard.set(Array(set).sorted(), forKey: registryKey)
    }
}
