// Windows exe 图标：把 assets/icon.ico 嵌进可执行文件，
// 安装/桌面/任务栏直接显示 BridgeHelper 图标（深蓝底橙色波浪线）。
// 用 Windows SDK 自带 rc.exe 编译资源，不引入新依赖（Cargo.lock 不变）。
// 非 Windows 目标跳过（窗口图标由 gui.rs 的 viewport icon 提供）。
use std::path::PathBuf;

fn find_rc() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("RC") {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    for base in [
        r"C:\Program Files (x86)\Windows Kits\10\bin",
        r"C:\Program Files\Windows Kits\10\bin",
    ] {
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("rc.exe"))
            .filter(|p| p.exists())
            .collect();
        versions.sort();
        if let Some(p) = versions.pop() {
            return Some(p);
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rc_file = out.join("icon.rc");
    let res_file = out.join("icon.res");
    let icon = manifest.join("assets").join("icon.ico");
    let rc_text = format!("1 ICON \"{}\"\n", icon.display().to_string().replace('\\', "\\\\"));
    if std::fs::write(&rc_file, rc_text).is_err() {
        println!("cargo:warning=写 icon.rc 失败，exe 将无图标");
        return;
    }
    let Some(rc) = find_rc() else {
        println!("cargo:warning=找不到 Windows SDK rc.exe，exe 将无图标");
        return;
    };
    let status = std::process::Command::new(rc)
        .arg("/nologo")
        .arg(format!("/fo{}", res_file.display()))
        .arg(&rc_file)
        .status();
    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg={}", res_file.display());
        }
        other => {
            println!("cargo:warning=rc.exe 编译图标资源失败: {other:?}，exe 将无图标");
        }
    }
}
