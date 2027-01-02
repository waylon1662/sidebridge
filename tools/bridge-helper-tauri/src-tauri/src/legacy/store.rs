//! 记住登录态：服务器地址 + 界面语言存普通配置（用户配置目录），
//! 管理员令牌存系统凭据库（keyring：Windows 凭据管理器 / macOS 钥匙串）。
//! 管理员密码、Apple ID 密码一律不落盘、不进凭据库。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const KEYRING_SERVICE: &str = "SideBridge BridgeHelper";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct Config {
    /// 上次连通的服务器地址（无尾斜杠）；退出忘记后清空。
    #[serde(default)]
    pub server: String,
    /// 界面语言：false=中文，true=English。
    #[serde(default)]
    pub english: bool,
    /// 传输模式：auto/direct/loopback（设置页三档，见 settings_page）。
    #[serde(default)]
    pub transport: String,
    /// 上次备份时间（unix 秒，本地记录；0=从未记录）。主页提醒用。
    #[serde(default)]
    pub last_backup_unix: i64,
    /// 上次检查小助手新版时间（unix 秒），每天最多查一次。
    #[serde(default)]
    pub last_update_check_unix: i64,
    /// 记住登录的令牌过期时间（unix 秒，服务端 expiresAt；0=未知）。
    /// 过期本地直接回连接页，不拿过期令牌自动连（记住 30 天口径）。
    #[serde(default)]
    pub token_expires_at_unix: i64,
    /// 过期时间绑定的服务器；与 server 不一致时过期不算数、令牌不自动用。
    #[serde(default)]
    pub token_server: String,
    /// 令牌清除墓碑（旧版单服务器字段，读时并入列表）。
    #[serde(default)]
    pub token_cleared_server: String,
    /// 令牌清除墓碑列表：多台服务器各自清除失败互不覆盖。
    /// 凭据库删除失败时旧令牌还在，下次启动靠墓碑拦复活；
    /// 新登录成功或清除成功才撤该服务器的墓碑。
    #[serde(default)]
    pub token_cleared_servers: Vec<String>,
}

/// 用户配置目录：Windows %APPDATA%，macOS ~/Library/Application Support，
/// Linux $XDG_CONFIG_HOME 或 ~/.config。拿不到返回 None（不持久化，不报错）。
pub(crate) fn config_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|d| PathBuf::from(d).join("SideBridge").join("BridgeHelper"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|d| {
            PathBuf::from(d)
                .join("Library")
                .join("Application Support")
                .join("SideBridge")
                .join("BridgeHelper")
        })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Some(d) = std::env::var_os("XDG_CONFIG_HOME") {
            if !d.is_empty() {
                return Some(PathBuf::from(d).join("sidebridge").join("bridgehelper"));
            }
        }
        std::env::var_os("HOME").map(|d| {
            PathBuf::from(d)
                .join(".config")
                .join("sidebridge")
                .join("bridgehelper")
        })
    }
}

/// 配置目录权限收紧（SB-HLP-14）：unix 建后/已存在都校正
/// 0700，同机其他用户不能列目录。失败不阻断（文件本身
/// 0600），只尽力。Windows APPDATA 默认用户私有，不动
/// （junction/符号链接在 Windows 侧无收紧动作，不跟随改
/// 目标 ACL）。
///
/// N-4：配置目录本身是符号链接时不跟随收紧——目标可能是
/// 用户自设的共享/同步目录，擅自改成 0700 是误改。只跳过
/// 收紧、不拒绝使用该目录（单实例锁靠 canonicalize 把别名
/// 收敛到同一物理目录，见 canonical_lock_dir；配置/锁文件
/// 本身仍 0600，目标目录权限由用户自负）。实现上不用
/// 「先查链接再按路径 chmod」（检查与 chmod 之间路径可被
/// 换成链接，仍会跟随），而是以 O_NOFOLLOW|O_DIRECTORY
/// 打开目录拿到 fd 再对 fd 收紧：链接直接打开失败跳过，
/// 打开成功后 fd 钉住该目录 inode，路径事后被换也不误改。
pub(crate) fn tighten_config_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        // O_NOFOLLOW：末级是符号链接时打开失败，不跟随到
        // 目标；O_DIRECTORY：不是目录（普通文件等）同样
        // 失败跳过。macOS 与 Linux 数值不同（同锁文件处）。
        #[cfg(target_os = "macos")]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(target_os = "macos")]
        const O_DIRECTORY: i32 = 0x0010_0000;
        #[cfg(not(target_os = "macos"))]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(not(target_os = "macos"))]
        const O_DIRECTORY: i32 = 0o200000;
        let mut options = std::fs::OpenOptions::new();
        options.read(true).custom_flags(O_NOFOLLOW | O_DIRECTORY);
        if let Ok(file) = options.open(dir) {
            let _ = file.set_permissions(
                std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

fn config_path() -> Option<PathBuf> {
    // 环境变量给相对路径时拒绝，不写到当前目录。
    config_dir().filter(|d| d.is_absolute()).map(|d| d.join("config.json"))
}

/// 单实例锁（SB-HLP-08/16、REV-V04 路径别名）：锁文件在
/// 配置目录，GUI 与 CLI 共用。别名结论（代码级）：
/// - 符号链接/junction/大小写/8.3 短路径/相对路径只要最终
///   指向同一锁文件，LockFileEx/flock 按文件对象加锁，别名
///   本身绕不过；再加 canonicalize 规范化目录、拒绝相对路径
///   与锁文件本身是链接，堵住「链接指向别处分叉锁」。
/// - 改 APPDATA/HOME/XDG 指向另一个目录 = 另一把锁、另一份
///   配置（凭据库仍共享），属用户自担分叉，文档明说。
/// - Windows 打开锁文件不共享 DELETE，持有期间不能删除/
///   改名替换出新文件分叉；Unix 加锁后核对路径 inode 与
///   fd inode 一致，不一致重试。锁文件不删。
/// - 锁不可用一律 fail-closed 报错，不再退回仅同会话的
///   Local 互斥量假装单实例（跨会话会双开）。
pub(crate) struct InstanceLock {
    _file: std::fs::File,
}

const ALREADY_RUNNING: &str =
    "BridgeHelper 已经运行（图形界面或命令行），请先关闭现有窗口/命令再试。";

/// 锁目录规范化：相对路径拒绝；建目录、收紧权限后
/// canonicalize（解析符号链接/junction/短路径/大小写），
/// 不同别名收敛到同一物理目录。
fn canonical_lock_dir(dir: &Path) -> Result<PathBuf, String> {
    if !dir.is_absolute() {
        return Err("小助手配置目录不是绝对路径，无法建立单实例锁".into());
    }
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("无法创建小助手锁目录：{e}"))?;
    tighten_config_dir(dir);
    std::fs::canonicalize(dir)
        .map_err(|e| format!("无法规范化小助手锁目录：{e}"))
}

pub(crate) fn acquire_instance_lock() -> Result<InstanceLock, String> {
    let dir = config_dir()
        .ok_or_else(|| "找不到用户配置目录，无法建立单实例锁".to_string())?;
    acquire_instance_lock_in(&dir)
}

#[cfg(windows)]
fn acquire_instance_lock_in(dir: &Path) -> Result<InstanceLock, String> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    let dir = canonical_lock_dir(dir)?;
    let path = dir.join("bridgehelper.lock");
    // 锁文件本身是链接（符号链接/junction 残留）时拒绝：
    // 跟随它等于把锁放到别处，可与正常实例分叉双开。
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err("小助手单实例锁文件是链接，已拒绝启动；请删除该链接后重试（不要删除正常锁文件）".into());
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true);
    // FILE_SHARE_READ|WRITE，不共享 DELETE：持有期间锁文件
    // 不能被删除/改名替换；第二实例仍能打开、由 LockFileEx
    // 判定占用。FILE_FLAG_OPEN_REPARSE_POINT：竞态下被换成
    // 链接时打开链接本身，随后按属性拒绝，不跟随分叉。
    options.share_mode(0x1 | 0x2);
    options.custom_flags(0x0020_0000);
    let file = options.open(&path)
        .map_err(|e| format!("无法打开小助手单实例锁：{e}"))?;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    if let Ok(meta) = file.metadata() {
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("小助手单实例锁文件是链接，已拒绝启动；请删除该链接后重试".into());
        }
    }
    // OVERLAPPED 零初始化（偏移 0）；锁 1 字节即可互斥。
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: *mut std::ffi::c_void,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            file: *mut std::ffi::c_void,
            flags: u32,
            reserved: u32,
            bytes_low: u32,
            bytes_high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x2;
    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x1;
    let mut ov = Overlapped {
        internal: 0, internal_high: 0, offset: 0, offset_high: 0,
        event: std::ptr::null_mut(),
    };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0, 1, 0, &mut ov,
        )
    };
    if ok == 0 {
        let error = std::io::Error::last_os_error();
        // ERROR_LOCK_VIOLATION(33)：已被另一实例（或 CLI）占用，
        // 跨登录会话同样判定（同一文件对象）。
        if error.raw_os_error() == Some(33) {
            return Err(ALREADY_RUNNING.into());
        }
        // 其它错误 fail-closed，不退回同会话互斥量双开。
        return Err(format!("无法取得小助手单实例锁：{error}"));
    }
    Ok(InstanceLock { _file: file })
}

#[cfg(unix)]
fn acquire_instance_lock_in(dir: &Path) -> Result<InstanceLock, String> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let dir = canonical_lock_dir(dir)?;
    let path = dir.join("bridgehelper.lock");
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
        fn getuid() -> u32;
    }
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    // O_NOFOLLOW：锁文件是符号链接直接 ELOOP 拒绝，不跟随
    // 到别处分叉锁。macOS 与 Linux 数值不同。
    #[cfg(target_os = "macos")]
    const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(not(target_os = "macos"))]
    const O_NOFOLLOW: i32 = 0o400000;
    // 删除/改名竞态：加锁后核对路径当前 inode 与 fd inode，
    // 不一致说明锁住的是已被替换的旧文件，关掉重试新文件。
    for _attempt in 0..3 {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW);
        let file = match options.open(&path) {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(40) // ELOOP
                || e.raw_os_error() == Some(62) => {
                return Err("小助手单实例锁文件是符号链接，已拒绝启动；请删除该链接后重试（不要删除正常锁文件）".into());
            }
            Err(e) => {
                return Err(format!("无法打开小助手单实例锁：{e}"));
            }
        };
        let meta = file.metadata()
            .map_err(|e| format!("无法核对小助手单实例锁：{e}"))?;
        if !meta.is_file() || meta.uid() != unsafe { getuid() } {
            return Err("小助手单实例锁文件不是本用户的普通文件，已拒绝启动；请检查配置目录后重试".into());
        }
        if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                return Err(ALREADY_RUNNING.into());
            }
            return Err(format!("无法取得小助手单实例锁：{error}"));
        }
        // 路径仍指向刚锁住的文件才算数；被替换则重试。
        match std::fs::symlink_metadata(&path) {
            Ok(current)
                if !current.file_type().is_symlink()
                    && current.dev() == meta.dev()
                    && current.ino() == meta.ino() =>
            {
                return Ok(InstanceLock { _file: file });
            }
            _ => continue,
        }
    }
    Err("小助手单实例锁文件反复被替换，无法确认单实例；请关闭其它小助手、检查配置目录后重试".into())
}

#[cfg(not(any(windows, unix)))]
fn acquire_instance_lock_in(_dir: &Path) -> Result<InstanceLock, String> {
    Err("此平台不支持单实例锁，已拒绝启动".into())
}

/// Replace the destination without first deleting the only good copy.
/// MoveFileExW with REPLACE_EXISTING replaces the file in-place on the
/// same volume; if it fails, the original config remains untouched.
#[cfg(windows)]
fn replace_config_file(tmp: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let from: Vec<u16> = tmp.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let to: Vec<u16> = destination.as_os_str().encode_wide()
        .chain(std::iter::once(0)).collect();
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new_name: *const u16, flags: u32) -> i32;
    }
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_config_file(tmp: &Path, destination: &Path) -> std::io::Result<()> {
    std::fs::rename(tmp, destination)
}

/// 服务器地址归一化：与 validate_server 同一口径（尾点/默认端口/
/// 前导零端口/IPv6 规范形都收敛），凭据库条目不因写法串位。
/// 不合规的原样 trim（校验在登录/自动登录处拦）。
pub(crate) fn normalize_server(server: &str) -> String {
    let t = server.trim().trim_end_matches('/');
    if t.is_empty() { return String::new(); }
    crate::legacy::validate_server(t).unwrap_or_else(|_| t.to_string())
}

/// 墓碑列表归一化：合并旧单字段、去重、限 64 条防配置膨胀。
pub(crate) fn normalize_cleared(list: Vec<String>, legacy: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in list.iter().map(|x| x.as_str()).chain([legacy]) {
        let n = normalize_server(item);
        if !n.is_empty() && !out.contains(&n) {
            out.push(n);
        }
        if out.len() >= 64 { break; }
    }
    out
}

fn cleanup_stale_config_temps(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return; };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(id) = name.strip_prefix("config.json.tmp-") else { continue; };
        if uuid::Uuid::parse_str(id).is_err() { continue; }
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) { continue; }
        let Ok(modified) = entry.metadata().and_then(|m| m.modified()) else { continue; };
        let stale = now.duration_since(modified)
            .map(|age| age >= std::time::Duration::from_secs(24 * 60 * 60))
            .unwrap_or(false);
        if stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// 配置读取结果（SB-HLP-13）：不存在与损坏必须区分。
/// 损坏/超限时原文件改名备份，界面明说，不静默当新用户
/// 后被下一次保存覆盖掉原件（墓碑/服务器一起丢）。
#[derive(Debug, Clone)]
pub(crate) enum ConfigLoad {
    Ok(Config),
    Missing(Config),
    /// 损坏原件已备份到该路径（None=备份也失败，原件仍在，
    /// 下一次保存会覆盖，界面须明说）。
    Corrupt { config: Config, backup: Option<PathBuf> },
}
impl ConfigLoad {
    pub(crate) fn into_config(self) -> Config {
        match self {
            ConfigLoad::Ok(c) | ConfigLoad::Missing(c) => c,
            ConfigLoad::Corrupt { config, .. } => config,
        }
    }
    pub(crate) fn corrupt_notice(&self) -> Option<String> {
        match self {
            ConfigLoad::Corrupt { backup: Some(p), .. } => Some(format!(
                "原来的配置文件损坏或过大，已备份为 {} 并按新配置启动；记住的登录/墓碑可能已丢失，请重新登录。",
                p.display())),
            ConfigLoad::Corrupt { backup: None, .. } => Some(
                "原来的配置文件损坏或过大，备份也失败，已按新配置启动；下一次保存会覆盖原文件，记住的登录可能已丢失，请重新登录。".into()),
            _ => None,
        }
    }
}

/// 损坏配置备份名：config.json.bad-<unix秒>，同秒冲突加序号。
pub(crate) fn corrupt_backup_name(unix_secs: i64, taken: &[String]) -> String {
    let base = format!("config.json.bad-{unix_secs}");
    if !taken.iter().any(|t| t == &base) { return base; }
    for n in 2..1000 {
        let name = format!("{base}-{n}");
        if !taken.iter().any(|t| t == &name) { return name; }
    }
    format!("{base}-{}", uuid::Uuid::new_v4())
}

pub(crate) fn load_config() -> Config {
    load_config_detailed().into_config()
}

pub(crate) fn load_config_detailed() -> ConfigLoad {
    let Some(path) = config_path() else {
        return ConfigLoad::Missing(Config::default());
    };
    if !path.exists() {
        return ConfigLoad::Missing(Config::default());
    }
    // GUI 单实例锁已在 App::new 前取得；只清理超过 24 小时的本程序 UUID 临时文件。
    if let Some(dir) = path.parent() {
        cleanup_stale_config_temps(dir);
    }
    // 配置限长读：异常大文件不整包进内存。读不到/超限/
    // 解析失败都算损坏：先备份原件再用默认（SB-HLP-13）。
    let parsed: Option<Config> = std::fs::File::open(&path).ok()
        .and_then(|f| {
            use std::io::Read;
            let mut s = String::new();
            f.take(256 * 1024 + 1).read_to_string(&mut s).ok()
                .filter(|_| s.len() <= 256 * 1024).map(|_| s)
        })
        .and_then(|s| serde_json::from_str(&s).ok());
    let (mut cfg, corrupt_backup) = match parsed {
        Some(c) => (c, None),
        None => {
            let backup = (|| -> Option<PathBuf> {
                let dir = path.parent()?;
                let taken: Vec<String> = std::fs::read_dir(dir).ok()?
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64).unwrap_or(0);
                let dest = dir.join(corrupt_backup_name(now, &taken));
                std::fs::rename(&path, &dest).ok()?;
                Some(dest)
            })();
            (Config::default(), Some(backup))
        }
    };
    cfg.server = normalize_server(&cfg.server);
    cfg.token_server = normalize_server(&cfg.token_server);
    cfg.token_cleared_server = normalize_server(&cfg.token_cleared_server);
    cfg.token_cleared_servers = normalize_cleared(
        cfg.token_cleared_servers, &cfg.token_cleared_server);
    cfg.token_cleared_server = cfg.token_cleared_servers.first()
        .cloned().unwrap_or_default();
    cfg.transport = cfg.transport.trim().to_ascii_lowercase();
    if !matches!(cfg.transport.as_str(), "auto" | "direct" | "loopback") {
        cfg.transport = "auto".into();
    }
    // 备份时间钳制：未来时间（时钟错/手改配置）不算「今天已备份」。
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if cfg.last_backup_unix > now {
        cfg.last_backup_unix = 0;
    }
    if cfg.last_update_check_unix > now {
        cfg.last_update_check_unix = 0;
    }
    // 令牌过期远期脏值（>31 天）按已过期处理：写 1 而非 0，
    // 0 会被当未知回填 30 天，脏值反而复活自动登录。
    if cfg.token_expires_at_unix > now + 31 * 86_400 {
        cfg.token_expires_at_unix = 1;
    }
    if cfg.token_expires_at_unix < 0 {
        cfg.token_expires_at_unix = 0;
    }
    match corrupt_backup {
        Some(backup) => ConfigLoad::Corrupt { config: cfg, backup },
        None => ConfigLoad::Ok(cfg),
    }
}

/// 保存结果（SB-HLP-14）：「已替换但目录同步失败」与
/// 「没保存」分开，调用方不能把前者按失败重试墓碑逻辑，
/// 也不能假装持久性确定。
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum SaveOutcome {
    Saved,
    SavedDurabilityUncertain(String),
}
impl SaveOutcome {
    pub(crate) fn warning(&self) -> Option<&str> {
        match self {
            SaveOutcome::Saved => None,
            SaveOutcome::SavedDurabilityUncertain(m) => Some(m),
        }
    }
}

/// 存配置：原子写，失败返回 Err 由调用方明说（记住态不能假装存了）。
/// 目录同步失败走 SaveOutcome::SavedDurabilityUncertain，
/// 本包装按已保存返回 Ok（需要区分的调用方用 detailed）。
pub(crate) fn save_config(cfg: &Config) -> Result<(), String> {
    save_config_detailed(cfg).map(|_| ())
}

pub(crate) fn save_config_detailed(
    cfg: &Config,
) -> Result<SaveOutcome, String> {
    let Some(path) = config_path() else {
        return Err("找不到用户配置目录，设置没能保存".into());
    };
    // SB-HIST-08：首次建目录时记下已存在的祖先，保存后连
    // 新建的每一级目录一起同步，否则断电可能整条目录链消失、
    // 配置与墓碑一起丢。已有目录时只同步配置目录本身。
    let mut pre_existing_ancestor: Option<PathBuf> = None;
    if let Some(dir) = path.parent() {
        let mut cursor = Some(dir);
        while let Some(d) = cursor {
            if d.exists() {
                pre_existing_ancestor = Some(d.to_path_buf());
                break;
            }
            cursor = d.parent();
        }
        std::fs::create_dir_all(dir).map_err(|e| format!("配置目录建不了：{e}"))?;
        tighten_config_dir(dir);
    }
    let mut cfg = cfg.clone();
    cfg.server = normalize_server(&cfg.server);
    cfg.token_server = normalize_server(&cfg.token_server);
    cfg.token_cleared_servers = normalize_cleared(
        cfg.token_cleared_servers.clone(), &cfg.token_cleared_server);
    // 旧字段只留首条兼容旧版读，权威是列表。
    cfg.token_cleared_server = cfg.token_cleared_servers.first()
        .cloned().unwrap_or_default();
    let s = serde_json::to_string_pretty(&cfg).map_err(|e| format!("配置序列化失败：{e}"))?;
    // 唯一临时名防并发互踩；unix 0600（配置含服务器地址）。
    let tmp = path.with_file_name(format!("config.json.tmp-{}", uuid::Uuid::new_v4()));
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(s.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("配置写不了：{e}"));
    }
    if let Err(e) = replace_config_file(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("配置保存失败，旧配置已保留：{e}"));
    }
    // File sync persists the contents; syncing the parent directory also
    // persists the rename on Unix filesystems that support directory fsync.
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        // 同步配置目录；首次新建时逐级向上同步到已存在祖先
        // （含祖先本身，持久化新建子目录的目录项）。
        let mut cursor = Some(dir);
        loop {
            let Some(d) = cursor else { break; };
            if let Err(e) = std::fs::File::open(d).and_then(|f| f.sync_all()) {
                return Ok(SaveOutcome::SavedDurabilityUncertain(format!(
                    "配置已保存，但目录同步失败，断电后可能回退到旧配置：{e}")));
            }
            if pre_existing_ancestor.as_deref() == Some(d) {
                break;
            }
            cursor = d.parent();
        }
    }
    #[cfg(not(unix))]
    let _ = &pre_existing_ancestor;
    Ok(SaveOutcome::Saved)
}

/// 凭据库条目按服务器地址区分，换服务器不串令牌。
fn entry(server: &str) -> Option<keyring::Entry> {
    keyring::Entry::new(KEYRING_SERVICE, &normalize_server(server)).ok()
}

/// 记住登录是否真持久化：只有 Windows/macOS 接了系统
/// 凭据库；其它平台 keyring 是 mock，界面不得承诺记住
/// （SB-HLP-15），登录文案与存取都按此口径。
pub(crate) const REMEMBER_LOGIN_SUPPORTED: bool =
    cfg!(any(windows, target_os = "macos"));

pub(crate) fn load_token(server: &str) -> Option<String> {
    if !REMEMBER_LOGIN_SUPPORTED || server.is_empty() {
        return None;
    }
    entry(server)?
        .get_password()
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| crate::legacy::api::valid_token(t))
}

/// 存令牌失败返回 Err 文案，GUI 提示「这次没记住」但不阻止进主页。
pub(crate) fn save_token(server: &str, token: &str) -> Result<(), String> {
    if !REMEMBER_LOGIN_SUPPORTED {
        return Err("此平台不支持记住登录（无系统凭据库），本次登录关掉小助手后需重新登录".to_string());
    }
    if server.trim().is_empty() || !crate::legacy::api::valid_token(token) {
        return Err("令牌格式不对，未存入凭据库".to_string());
    }
    let e = entry(server).ok_or_else(|| "系统凭据库不可用".to_string())?;
    e.set_password(token)
        .map_err(|err| format!("令牌没能存进系统凭据库：{err}"))
}

/// 清令牌：失败返回 Err，调用方必须明说并可重试，不能吞掉假装已忘。
pub(crate) fn clear_token(server: &str) -> Result<(), String> {
    // 不支持记住的平台从没存过令牌，清除视为已完成，
    // 不立墓碑、不误报删除失败。
    if !REMEMBER_LOGIN_SUPPORTED || server.is_empty() { return Ok(()); }
    let e = entry(server).ok_or_else(|| "系统凭据库不可用，令牌没删掉".to_string())?;
    match e.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(err) => Err(format!("凭据库令牌没删掉：{err}，请重试退出")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_no_password() {
        let cfg = Config {
            server: "https://sr.example.com".into(),
            english: true,
            transport: "direct".into(),
            last_backup_unix: 1_700_000_000,
            last_update_check_unix: 0,
            token_expires_at_unix: 1_800_000_000,
            token_server: "https://sr.example.com".into(),
            token_cleared_server: String::new(),
            token_cleared_servers: vec!["https://a.example.com".into()],
        };
        let s = serde_json::to_string(&cfg).unwrap();
        // 配置里只有过期时间字段名带 token，不存令牌/密码本身。
        assert!(!s.contains("password") && !s.contains("\"token\":") && !s.contains("adminToken"));
        let back: Config = serde_json::from_str(&s).unwrap();
        assert_eq!(back.server, cfg.server);
        assert!(back.english);
        assert_eq!(back.transport, "direct");
        // 旧/空配置也能读
        let empty: Config = serde_json::from_str("{}").unwrap();
        assert!(empty.server.is_empty() && !empty.english);
    }

    #[test]
    fn corrupt_backup_name_avoids_collision() {
        // SB-HLP-13：损坏备份名不覆盖已有备份。
        assert_eq!(corrupt_backup_name(100, &[]), "config.json.bad-100");
        let taken = vec!["config.json.bad-100".to_string()];
        assert_eq!(corrupt_backup_name(100, &taken), "config.json.bad-100-2");
        let load = ConfigLoad::Corrupt {
            config: Config::default(), backup: None };
        assert!(load.corrupt_notice().unwrap().contains("备份也失败"));
        assert!(ConfigLoad::Missing(Config::default())
            .corrupt_notice().is_none());
    }

    #[test]
    fn save_outcome_distinguishes_durability() {
        // SB-HLP-14：已替换但同步失败不是保存失败。
        assert_eq!(SaveOutcome::Saved.warning(), None);
        let uncertain = SaveOutcome::SavedDurabilityUncertain(
            "配置已保存，但目录同步失败".into());
        assert!(uncertain.warning().unwrap().contains("已保存"));
    }

    #[cfg(unix)]
    #[test]
    fn tighten_config_dir_does_not_follow_symlink() {
        // N-4：配置目录本身是符号链接时不跟随收紧，目标
        // 目录权限原样保留；真实目录仍收紧到 0700；普通
        // 文件/悬空链接不误改、不 panic。Windows 侧
        // tighten_config_dir 本就是 no-op，整测 cfg(unix)
        // 排除，避免跨平台误断言。
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "bridgehelper-tighten-test-{}", uuid::Uuid::new_v4()));
        let target = base.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::set_permissions(
            &target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = base.join("cfg-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        tighten_config_dir(&link);
        let mode = std::fs::metadata(&target).unwrap()
            .permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "符号链接目标权限不得被收紧误改");

        let real = base.join("cfg-real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::set_permissions(
            &real, std::fs::Permissions::from_mode(0o755)).unwrap();
        tighten_config_dir(&real);
        let mode = std::fs::metadata(&real).unwrap()
            .permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "真实配置目录仍应收紧到 0700");

        let file = base.join("not-a-dir");
        std::fs::write(&file, b"").unwrap();
        std::fs::set_permissions(
            &file, std::fs::Permissions::from_mode(0o644)).unwrap();
        tighten_config_dir(&file);
        let mode = std::fs::metadata(&file).unwrap()
            .permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "普通文件不得被当目录收紧");

        let dangling = base.join("dangling");
        std::os::unix::fs::symlink(base.join("missing"), &dangling)
            .unwrap();
        tighten_config_dir(&dangling);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn instance_lock_alias_and_relative_path() {
        // REV-V04/SB-HLP-16：相对路径拒绝；同一物理目录的
        // 别名（unix 符号链接）第二把锁必须判已运行；锁文件
        // 本身是链接时拒绝启动而不是跟随分叉。
        assert!(acquire_instance_lock_in(Path::new("relative/dir")).is_err());
        let base = std::env::temp_dir().join(format!(
            "bridgehelper-lock-test-{}", uuid::Uuid::new_v4()));
        let dir = base.join("cfg");
        std::fs::create_dir_all(&dir).unwrap();
        let _first = acquire_instance_lock_in(&dir).unwrap();
        let second = acquire_instance_lock_in(&dir);
        assert!(second.is_err());
        #[cfg(unix)]
        {
            let alias = base.join("alias");
            std::os::unix::fs::symlink(&dir, &alias).unwrap();
            let via_alias = acquire_instance_lock_in(&alias);
            assert!(via_alias.is_err());
            assert!(format!("{:?}", via_alias.err())
                .contains("已经运行"));
        }
        drop(_first);
        // 释放后可重新取得（锁文件保留不删）。
        let _again = acquire_instance_lock_in(&dir).unwrap();
        drop(_again);
        #[cfg(unix)]
        {
            let lock_path = dir.join("bridgehelper.lock");
            std::fs::remove_file(&lock_path).unwrap();
            let target = base.join("elsewhere.lock");
            std::fs::write(&target, b"").unwrap();
            std::os::unix::fs::symlink(&target, &lock_path).unwrap();
            let via_link = acquire_instance_lock_in(&dir);
            assert!(via_link.is_err());
            assert!(format!("{:?}", via_link.err())
                .contains("符号链接"));
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn remember_login_platform_gate() {
        // SB-HLP-15：非 Windows/macOS 不承诺记住，存取一致。
        if !REMEMBER_LOGIN_SUPPORTED {
            assert!(save_token("https://sr.example.com", "abc-123")
                .unwrap_err().contains("不支持记住登录"));
            assert_eq!(load_token("https://sr.example.com"), None);
            assert!(clear_token("https://sr.example.com").is_ok());
        }
    }
}
