fn main() {
    tauri_build::build();
    // 2026-12-31 闪退修复：后端并入后命令 future 很大，Windows
    // 主线程默认栈预留只有 1MiB，启动即 0xc00000fd 栈溢出。
    // 主线程栈预留提到 64MiB（虚拟内存按需提交，不占实际内存）。
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-arg=/STACK:67108864");
    }
}
