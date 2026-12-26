pub mod discord_core;

use discord_core::AppInfo;
use tauri::Manager;

#[tauri::command]
fn get_app_info() -> AppInfo {
    discord_core::app_info()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .invoke_handler(tauri::generate_handler![get_app_info])
        .run(tauri::generate_context!());

    if let Err(err) = result {
        eprintln!("error while running Discord Admin Suite: {err}");
        std::process::exit(1);
    }
}
