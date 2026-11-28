// Commands are only called from Rust (not from JavaScript), but must be declared.
const COMMANDS: &[&str] = &["apps", "device", "uninstall", "permissions", "requestPermission", "configureAutoScan", "wifi", "traffic", "scanStatus"];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).android_path("android").build();
}
