package de.rammeng.lts.androidguard

import android.Manifest
import android.app.Activity
import android.app.AppOpsManager
import android.app.KeyguardManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.os.Process
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.net.Inet4Address

@InvokeArg
class UninstallArgs {
    var `package`: String? = null
}

@InvokeArg
class PermissionArgs {
    var name: String? = null
}

@InvokeArg
class ScanStatusArgs {
    var state: String = "progress"
    var title: String = ""
    var text: String = ""
    var done: Int = 0
    var total: Int = 0
    var alert: Boolean = false
}

@InvokeArg
class AutoScanArgs {
    var enabled: Boolean = false
    var hours: Long = 168
    var dataDir: String? = null
}

/** Sensitive runtime permissions that malware typically abuses. */
private val SENSITIVE = setOf(
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
    "android.permission.READ_CALL_LOG", "android.permission.CALL_PHONE", "android.permission.READ_CONTACTS",
    "android.permission.RECORD_AUDIO", "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION", "android.permission.READ_PHONE_STATE",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BODY_SENSORS"
)

private const val LOCAL_NETWORK = "android.permission.ACCESS_LOCAL_NETWORK"

@TauriPlugin
class GuardPlugin(private val activity: Activity) : Plugin(activity) {

    /** Installed apps with APK paths, installer and sensitive permissions. Runs off the UI thread. */
    @Command
    fun apps(invoke: Invoke) {
        Thread {
            try {
                val list = JSArray()
                for (app in collectApps()) list.put(app)
                val ret = JSObject()
                ret.put("apps", list)
                invoke.resolve(ret)
            } catch (e: Exception) {
                invoke.reject(e.message ?: "listing apps failed")
            }
        }.start()
    }

    @Command
    fun device(invoke: Invoke) {
        try {
            invoke.resolve(deviceInfo())
        } catch (e: Exception) {
            invoke.reject(e.message ?: "reading the device state failed")
        }
    }

    /** Opens the system dialog – apps cannot remove other apps silently. */
    @Command
    fun uninstall(invoke: Invoke) {
        val args = invoke.parseArgs(UninstallArgs::class.java)
        val pkg = args.`package`
        if (pkg.isNullOrBlank()) {
            invoke.reject("missing package")
            return
        }
        val intent = Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg"))
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        activity.startActivity(intent)
        invoke.resolve(JSObject())
    }

    /** Which optional permissions are granted? */
    @Command
    fun permissions(invoke: Invoke) {
        val o = JSObject()
        o.put("notifications", if (Build.VERSION.SDK_INT >= 33) {
            ContextCompat.checkSelfPermission(activity, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else {
            NotificationManagerCompat.from(activity).areNotificationsEnabled()
        })
        o.put("allFiles", if (Build.VERSION.SDK_INT >= 30) {
            Environment.isExternalStorageManager()
        } else {
            ContextCompat.checkSelfPermission(activity, Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
        })
        val power = activity.getSystemService(Context.POWER_SERVICE) as PowerManager
        o.put("battery", power.isIgnoringBatteryOptimizations(activity.packageName))
        o.put("location", hasLocation())
        o.put("localNetwork", hasLocalNetwork())
        invoke.resolve(o)
    }

    private fun hasUsageAccess(): Boolean {
        val ops = activity.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        @Suppress("DEPRECATION")
        val mode = if (Build.VERSION.SDK_INT >= 29) {
            ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), activity.packageName)
        } else {
            ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), activity.packageName)
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    /**
     * Data sent and received per app in the last [hours] hours, split into Wi-Fi and mobile data.
     * Android doesn't let apps see other apps' connections, but the per-app traffic statistics are
     * available with usage access.
     */
    @Command
    fun traffic(invoke: Invoke) {
        Thread {
            try {
                invoke.resolve(trafficInfo(24))
            } catch (e: Exception) {
                invoke.reject(e.message ?: "reading traffic statistics failed")
            }
        }.start()
    }

    @Suppress("DEPRECATION")
    private fun trafficInfo(hours: Long): JSObject {
        val o = JSObject()
        val allowed = hasUsageAccess()
        o.put("permission", allowed)
        o.put("hours", hours)
        val apps = JSArray()
        o.put("apps", apps)
        if (!allowed) return o
        val nsm = activity.getSystemService(Context.NETWORK_STATS_SERVICE) as NetworkStatsManager
        val end = System.currentTimeMillis()
        val start = end - hours * 3600_000L
        // uid -> [rx wifi, tx wifi, rx mobile, tx mobile]
        val per = HashMap<Int, LongArray>()
        for ((type, idx) in listOf(ConnectivityManager.TYPE_WIFI to 0, ConnectivityManager.TYPE_MOBILE to 2)) {
            try {
                val stats = nsm.querySummary(type, null, start, end)
                val b = NetworkStats.Bucket()
                while (stats.hasNextBucket()) {
                    stats.getNextBucket(b)
                    val a = per.getOrPut(b.uid) { LongArray(4) }
                    a[idx] += b.rxBytes
                    a[idx + 1] += b.txBytes
                }
                stats.close()
            } catch (_: Exception) {
            }
        }
        val pm = activity.packageManager
        for ((uid, a) in per) {
            if (a.sum() == 0L) continue
            val pkgs = pm.getPackagesForUid(uid)
            val pkg = pkgs?.firstOrNull() ?: ""
            val label = when {
                uid == NetworkStats.Bucket.UID_REMOVED -> "Removed apps"
                uid == NetworkStats.Bucket.UID_TETHERING -> "Hotspot / tethering"
                uid == Process.SYSTEM_UID || uid == 0 -> "Android system"
                pkg.isEmpty() -> "uid $uid"
                else -> try {
                    pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
                } catch (_: Exception) {
                    pkg
                }
            }
            val e = JSObject()
            e.put("label", label)
            e.put("package", pkg)
            e.put("shared", (pkgs?.size ?: 0) > 1)
            e.put("rxWifi", a[0])
            e.put("txWifi", a[1])
            e.put("rxMobile", a[2])
            e.put("txMobile", a[3])
            apps.put(e)
        }
        return o
    }

    /** Android 17+ blocks connections to the local network for apps without this permission. */
    private fun hasLocalNetwork(): Boolean =
        Build.VERSION.SDK_INT < 37 ||
            ContextCompat.checkSelfPermission(activity, LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED

    private fun hasLocation(): Boolean =
        ContextCompat.checkSelfPermission(activity, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED

    /**
     * Current network (address, gateway, DNS) and Wi-Fi details: name, encryption, signal and the
     * networks nearby. Android only reveals Wi-Fi names with location access and location turned on.
     */
    @Command
    fun wifi(invoke: Invoke) {
        Thread {
            try {
                invoke.resolve(wifiInfo())
            } catch (e: Exception) {
                invoke.reject(e.message ?: "reading Wi-Fi state failed")
            }
        }.start()
    }

    @Suppress("DEPRECATION")
    private fun wifiInfo(): JSObject {
        val o = JSObject()
        val cm = activity.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val net = cm.activeNetwork
        val caps = net?.let { cm.getNetworkCapabilities(it) }
        val link = net?.let { cm.getLinkProperties(it) }
        val wireless = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        o.put("wireless", wireless)
        o.put("interface", link?.interfaceName ?: "")
        link?.linkAddresses?.firstOrNull { it.address is Inet4Address }?.let {
            o.put("ip", it.address.hostAddress ?: "")
            o.put("prefix", it.prefixLength)
        }
        link?.routes?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.let {
            o.put("gateway", it.gateway?.hostAddress ?: "")
        }
        val dns = JSArray()
        link?.dnsServers?.forEach { dns.put(it.hostAddress) }
        o.put("dns", dns)

        val locationOn = if (Build.VERSION.SDK_INT >= 28) {
            (activity.getSystemService(Context.LOCATION_SERVICE) as LocationManager).isLocationEnabled
        } else true
        o.put("locationPermission", hasLocation())
        o.put("localNetwork", hasLocalNetwork())
        o.put("locationEnabled", locationOn)

        val wm = activity.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val nearby = JSArray()
        val results = if (hasLocation()) try { wm.scanResults } catch (e: SecurityException) { emptyList() } else emptyList()
        if (hasLocation()) try { wm.startScan() } catch (_: Exception) {}
        for (r in results) {
            val n = JSObject()
            n.put("ssid", r.SSID ?: "")
            n.put("bssid", r.BSSID ?: "")
            n.put("capabilities", r.capabilities ?: "")
            n.put("rssi", r.level)
            n.put("frequency", r.frequency)
            nearby.put(n)
        }
        o.put("nearby", nearby)

        if (wireless) {
            val info = wm.connectionInfo
            if (info != null) {
                val c = JSObject()
                val ssid = info.ssid?.removeSurrounding("\"") ?: ""
                c.put("ssid", if (ssid == "<unknown ssid>") "" else ssid)
                val bssid = info.bssid ?: ""
                c.put("bssid", if (bssid == "02:00:00:00:00:00") "" else bssid)
                c.put("rssi", info.rssi)
                c.put("frequency", info.frequency)
                if (Build.VERSION.SDK_INT >= 31) c.put("securityType", info.currentSecurityType)
                c.put("capabilities", results.firstOrNull { it.BSSID.equals(bssid, true) }?.capabilities ?: "")
                o.put("connected", c)
            }
        }
        return o
    }

    /** Ask for a permission (dialog or the matching settings page). */
    @Command
    fun requestPermission(invoke: Invoke) {
        val name = invoke.parseArgs(PermissionArgs::class.java).name
        val pkg = activity.packageName
        when (name) {
            "notifications" -> if (Build.VERSION.SDK_INT >= 33) {
                ActivityCompat.requestPermissions(activity, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 4711)
            } else {
                open(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, pkg))
            }
            "allFiles" -> if (Build.VERSION.SDK_INT >= 30) {
                open(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$pkg")))
            } else {
                ActivityCompat.requestPermissions(activity, arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE), 4712)
            }
            "battery" -> open(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$pkg")))
            "location" -> ActivityCompat.requestPermissions(
                activity, arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION), 4713
            )
            "locationSettings" -> open(Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS))
            "usage" -> try {
                open(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS, Uri.parse("package:$pkg")))
            } catch (_: Exception) {
                open(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
            }
            "localNetwork" -> if (Build.VERSION.SDK_INT >= 37) {
                ActivityCompat.requestPermissions(activity, arrayOf(LOCAL_NETWORK), 4714)
            }
            else -> {
                invoke.reject("unknown permission")
                return
            }
        }
        invoke.resolve(JSObject())
    }

    /** Scan status in the notification shade (`progress`, `done` or `cancel`). */
    @Command
    fun scanStatus(invoke: Invoke) {
        val a = invoke.parseArgs(ScanStatusArgs::class.java)
        try {
            when (a.state) {
                "progress" -> ScanNotice.progress(activity, a.title, a.text, a.done, a.total)
                "done" -> ScanNotice.done(activity, a.title, a.text, a.alert)
                else -> ScanNotice.cancel(activity)
            }
        } catch (_: Exception) {
        }
        invoke.resolve(JSObject())
    }

    /** Schedule (or cancel) the periodic background scan. */
    @Command
    fun configureAutoScan(invoke: Invoke) {
        val args = invoke.parseArgs(AutoScanArgs::class.java)
        try {
            AutoScan.configure(activity, args.enabled, args.hours, args.dataDir ?: "")
            invoke.resolve(JSObject())
        } catch (e: Exception) {
            invoke.reject(e.message ?: "scheduling failed")
        }
    }

    private fun open(intent: Intent) {
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        activity.startActivity(intent)
    }

    private fun collectApps(): List<JSObject> {
        val pm = activity.packageManager
        val packages: List<PackageInfo> = if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
        }
        val resolver = activity.contentResolver
        val accessibility = Settings.Secure.getString(resolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) ?: ""
        val listeners = Settings.Secure.getString(resolver, "enabled_notification_listeners") ?: ""
        val dpm = activity.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val admins = dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet()

        val out = ArrayList<JSObject>()
        for (p in packages) {
            val ai: ApplicationInfo = p.applicationInfo ?: continue
            val pkg = p.packageName
            val installer = try {
                if (Build.VERSION.SDK_INT >= 30) {
                    pm.getInstallSourceInfo(pkg).installingPackageName
                } else {
                    @Suppress("DEPRECATION")
                    pm.getInstallerPackageName(pkg)
                }
            } catch (e: Exception) {
                null
            }
            val granted = JSArray()
            val requested = p.requestedPermissions
            val flags = p.requestedPermissionsFlags
            if (requested != null) {
                for (i in requested.indices) {
                    val perm = requested[i]
                    if (perm !in SENSITIVE) continue
                    // special app-op permissions (overlay, install apps) count as "requested"
                    val isGranted = flags == null || i >= flags.size ||
                        (flags[i] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0 ||
                        perm == "android.permission.SYSTEM_ALERT_WINDOW" ||
                        perm == "android.permission.REQUEST_INSTALL_PACKAGES"
                    if (isGranted) granted.put(perm.substringAfterLast('.'))
                }
            }
            val splits = JSArray()
            ai.splitSourceDirs?.forEach { splits.put(it) }

            val o = JSObject()
            o.put("package", pkg)
            o.put("label", pm.getApplicationLabel(ai).toString())
            o.put("version", p.versionName ?: "")
            o.put("apk", ai.sourceDir ?: "")
            o.put("splits", splits)
            o.put("installer", installer ?: "")
            o.put("system", (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0)
            o.put("firstInstall", p.firstInstallTime / 1000)
            o.put("permissions", granted)
            o.put("accessibility", accessibility.contains("$pkg/"))
            o.put("deviceAdmin", admins.contains(pkg))
            o.put("notificationListener", listeners.contains("$pkg/"))
            out.add(o)
        }
        return out
    }

    private fun deviceInfo(): JSObject {
        val resolver = activity.contentResolver
        val keyguard = activity.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val dpm = activity.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        val encryption = dpm.storageEncryptionStatus
        val roots = JSArray()
        for (path in listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/app/Superuser.apk", "/data/adb/magisk")) {
            if (File(path).exists()) roots.put(path)
        }
        val o = JSObject()
        o.put("release", Build.VERSION.RELEASE ?: "")
        o.put("sdk", Build.VERSION.SDK_INT)
        o.put("securityPatch", Build.VERSION.SECURITY_PATCH ?: "")
        o.put("manufacturer", Build.MANUFACTURER ?: "")
        o.put("model", Build.MODEL ?: "")
        o.put("developerOptions", Settings.Global.getInt(resolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1)
        o.put("adb", Settings.Global.getInt(resolver, Settings.Global.ADB_ENABLED, 0) == 1)
        o.put("secureLock", keyguard.isDeviceSecure)
        o.put("encrypted", encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
            encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER)
        @Suppress("DEPRECATION")
        o.put("unknownSources", Build.VERSION.SDK_INT < 26 &&
            Settings.Secure.getInt(resolver, Settings.Secure.INSTALL_NON_MARKET_APPS, 0) == 1)
        o.put("rootIndicators", roots)
        return o
    }
}
