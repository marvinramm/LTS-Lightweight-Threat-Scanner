//! LTS Android integration.
//!
//! Exposes the information only the Android APIs can provide – installed apps
//! with their APK files, installation source and sensitive permissions, and the
//! device security state – to the Rust backend. On other platforms all calls
//! return empty results, so the app compiles everywhere.

use serde::{Deserialize, Serialize};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::{Manager, Runtime};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[cfg(target_os = "android")]
    #[error(transparent)]
    PluginInvoke(#[from] tauri::plugin::mobile::PluginInvokeError),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppInfo {
    pub package: String,
    pub label: String,
    pub version: String,
    /// Path of the base APK (`/data/app/…/base.apk`).
    pub apk: String,
    /// Split APKs of app bundles.
    pub splits: Vec<String>,
    /// Package that installed the app (`com.android.vending` = Play Store, empty = unknown/manual).
    pub installer: String,
    pub system: bool,
    pub first_install: u64,
    /// Granted sensitive permissions (short names, e.g. `READ_SMS`).
    pub permissions: Vec<String>,
    /// Has an enabled accessibility service (can read and control the screen).
    pub accessibility: bool,
    /// Is an active device administrator.
    pub device_admin: bool,
    /// Can read all notifications.
    pub notification_listener: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceInfo {
    pub release: String,
    pub sdk: u32,
    /// `YYYY-MM-DD`
    pub security_patch: String,
    pub manufacturer: String,
    pub model: String,
    pub developer_options: bool,
    pub adb: bool,
    pub secure_lock: bool,
    pub encrypted: bool,
    pub unknown_sources: bool,
    pub root_indicators: Vec<String>,
}

/// Optional permissions LTS asks for in the welcome screen.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Permissions {
    pub notifications: bool,
    /// Access to shared storage (scanning the Downloads folder).
    pub all_files: bool,
    /// Exempt from battery optimisation (reliable background scans).
    pub battery: bool,
    /// Location access – Android only reveals Wi-Fi names and nearby networks with it.
    pub location: bool,
    /// Access to devices in the local network (Android 17+).
    pub local_network: bool,
}

/// One Wi-Fi network as reported by `WifiManager`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WifiNet {
    pub ssid: String,
    pub bssid: String,
    /// Scan-result capability string, e.g. `[WPA2-PSK-CCMP][ESS]`.
    pub capabilities: String,
    /// `WifiInfo.getCurrentSecurityType()` (Android 12+), -1 = unknown.
    pub security_type: Option<i32>,
    pub rssi: i32,
    /// MHz
    pub frequency: u32,
}

/// Data usage of one app (bytes).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppTraffic {
    pub label: String,
    pub package: String,
    /// The uid is shared by several packages.
    pub shared: bool,
    pub rx_wifi: u64,
    pub tx_wifi: u64,
    pub rx_mobile: u64,
    pub tx_mobile: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Traffic {
    /// Usage access granted?
    pub permission: bool,
    pub hours: u64,
    pub apps: Vec<AppTraffic>,
}

fn yes() -> bool {
    true
}

/// Active network and Wi-Fi state.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct WifiState {
    pub wireless: bool,
    pub interface: String,
    pub ip: Option<String>,
    pub prefix: u8,
    pub gateway: Option<String>,
    pub dns: Vec<String>,
    pub location_permission: bool,
    pub location_enabled: bool,
    /// `false` = Android 17+ blocks connections into the local network.
    #[serde(default = "yes")]
    pub local_network: bool,
    pub connected: Option<WifiNet>,
    pub nearby: Vec<WifiNet>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct AutoScanArgs<'a> {
    enabled: bool,
    hours: u64,
    data_dir: &'a str,
}

/// Scan status shown in the notification shade.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStatus {
    /// `progress`, `done` or `cancel`
    pub state: &'static str,
    pub title: String,
    pub text: String,
    pub done: u64,
    /// 0 = indeterminate
    pub total: u64,
    /// Result with findings: notify with sound.
    pub alert: bool,
}

#[derive(Serialize)]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct PermissionArgs<'a> {
    name: &'a str,
}

#[derive(Deserialize)]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
struct AppsResponse {
    apps: Vec<AppInfo>,
}

#[derive(Serialize)]
struct UninstallArgs<'a> {
    package: &'a str,
}

/// Access to the Android APIs.
pub struct AndroidGuard<R: Runtime> {
    #[cfg(target_os = "android")]
    handle: tauri::plugin::PluginHandle<R>,
    #[cfg(not(target_os = "android"))]
    _r: std::marker::PhantomData<fn() -> R>,
}

impl<R: Runtime> AndroidGuard<R> {
    /// All installed apps (including system apps).
    pub fn apps(&self) -> Result<Vec<AppInfo>> {
        #[cfg(target_os = "android")]
        {
            let r: AppsResponse = self.handle.run_mobile_plugin("apps", ())?;
            Ok(r.apps)
        }
        #[cfg(not(target_os = "android"))]
        Ok(Vec::new())
    }

    /// Security state of the device.
    pub fn device(&self) -> Result<DeviceInfo> {
        #[cfg(target_os = "android")]
        {
            Ok(self.handle.run_mobile_plugin("device", ())?)
        }
        #[cfg(not(target_os = "android"))]
        Ok(DeviceInfo::default())
    }

    /// Ask the user to uninstall an app (opens the system dialog).
    pub fn uninstall(&self, package: &str) -> Result<()> {
        #[cfg(target_os = "android")]
        {
            let _: serde_json::Value = self.handle.run_mobile_plugin("uninstall", UninstallArgs { package })?;
            Ok(())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = UninstallArgs { package };
            Err(Error::Other("uninstalling apps is only possible on Android".into()))
        }
    }
}

impl<R: Runtime> AndroidGuard<R> {
    pub fn permissions(&self) -> Result<Permissions> {
        #[cfg(target_os = "android")]
        {
            Ok(self.handle.run_mobile_plugin("permissions", ())?)
        }
        #[cfg(not(target_os = "android"))]
        Ok(Permissions { notifications: true, all_files: true, battery: true, location: true, local_network: true })
    }

    /// Network and Wi-Fi state (blocking – call off the main thread).
    pub fn wifi(&self) -> Result<WifiState> {
        #[cfg(target_os = "android")]
        {
            Ok(self.handle.run_mobile_plugin("wifi", ())?)
        }
        #[cfg(not(target_os = "android"))]
        Ok(WifiState::default())
    }

    /// Show/update/remove the scan status notification (blocking – call off the main thread).
    pub fn scan_status(&self, status: &ScanStatus) -> Result<()> {
        #[cfg(target_os = "android")]
        {
            let _: serde_json::Value = self.handle.run_mobile_plugin("scanStatus", status)?;
        }
        #[cfg(not(target_os = "android"))]
        let _ = status;
        Ok(())
    }

    /// Data usage per app over the last 24 hours (blocking – call off the main thread).
    pub fn traffic(&self) -> Result<Traffic> {
        #[cfg(target_os = "android")]
        {
            Ok(self.handle.run_mobile_plugin("traffic", ())?)
        }
        #[cfg(not(target_os = "android"))]
        Ok(Traffic::default())
    }

    /// `notifications`, `allFiles`, `battery`, `location`, `locationSettings`, `localNetwork` or `usage`.
    pub fn request_permission(&self, name: &str) -> Result<()> {
        #[cfg(target_os = "android")]
        {
            let _: serde_json::Value = self.handle.run_mobile_plugin("requestPermission", PermissionArgs { name })?;
            Ok(())
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = PermissionArgs { name };
            Ok(())
        }
    }

    /// Schedule the periodic background scan (WorkManager); `hours = 0` or `enabled = false` cancels it.
    pub fn configure_auto_scan(&self, enabled: bool, hours: u64, data_dir: &str) -> Result<()> {
        let args = AutoScanArgs { enabled: enabled && hours > 0, hours, data_dir };
        #[cfg(target_os = "android")]
        {
            let _: serde_json::Value = self.handle.run_mobile_plugin("configureAutoScan", args)?;
        }
        #[cfg(not(target_os = "android"))]
        let _ = args;
        Ok(())
    }
}

pub trait AndroidGuardExt<R: Runtime> {
    fn android_guard(&self) -> &AndroidGuard<R>;
}

impl<R: Runtime, T: Manager<R>> AndroidGuardExt<R> for T {
    fn android_guard(&self) -> &AndroidGuard<R> {
        self.state::<AndroidGuard<R>>().inner()
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("android-guard")
        .setup(|app, api| {
            #[cfg(target_os = "android")]
            let guard = AndroidGuard { handle: api.register_android_plugin("de.rammeng.lts.androidguard", "GuardPlugin")? };
            #[cfg(not(target_os = "android"))]
            let guard = {
                let _ = api;
                AndroidGuard::<R> { _r: std::marker::PhantomData }
            };
            app.manage(guard);
            Ok(())
        })
        .build()
}
