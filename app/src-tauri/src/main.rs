// Unter Windows im Release kein Konsolenfenster öffnen
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    lts_app_lib::run()
}
