fn main() {
    // Windows：把 FQ 图标嵌入 hapfq.exe（任务栏/资源管理器/卸载列表显示）。
    // 只在 MSVC 目标嵌入（CI windows 构建）；gnu 目标无 rc 编译器时跳过，不影响本地检查。
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/hapfq.ico");
        if let Err(e) = res.compile() {
            println!("cargo:warning=图标嵌入失败: {e}");
        }
    }
    println!("cargo:rerun-if-changed=../../assets/hapfq.ico");
}
