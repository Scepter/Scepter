//! `desktop`：内核自己建网卡、自己改系统设置（路由、DNS、防火墙）的系统。
//! 其他系统（iOS）只能由 App 打开网卡交给内核（托管模式，见 `Instance::start_hosted`）。

fn main() {
    println!("cargo::rustc-check-cfg=cfg(desktop)");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if matches!(os.as_str(), "linux" | "macos" | "windows") {
        println!("cargo::rustc-cfg=desktop");
    }
}
