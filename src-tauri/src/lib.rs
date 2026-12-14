pub mod analyzer;
pub mod config;
pub mod models;
pub mod os_adapter;
pub mod quarantine;
pub mod sandbox;
pub mod torrent;

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .run(tauri::generate_context!())
        .expect("error while running SaveTorrent application");
}
