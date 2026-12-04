fn main() {
    // Права администратора больше не нужны: системный прокси настраивается
    // для текущего пользователя, TUN-режим пока не используется.
    tauri_build::try_build(tauri_build::Attributes::new())
        .expect("не удалось выполнить tauri-build");

    // P2 Windows TUN: кладём wintun.dll рядом с exe для start_tun_windows.
    #[cfg(windows)]
    {
        let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let workspace = manifest.parent().unwrap_or(&manifest).to_path_buf();
        let dll = manifest.join("resources").join("wintun.dll");
        if dll.exists() {
            let profile = std::env::var("PROFILE").unwrap_or_else(|_| "debug".into());
            let target = std::env::var("CARGO_TARGET_DIR").map(std::path::PathBuf::from).unwrap_or_else(|_| workspace.join("target"));
            let out_dir = target.join(profile);
            let _ = std::fs::create_dir_all(&out_dir);
            let _ = std::fs::copy(&dll, out_dir.join("wintun.dll"));
            println!("cargo:rerun-if-changed={}", dll.display());
        }
    }
}
