package de.rammeng.lts.androidguard

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/** Entry point into the Rust scan engine (implemented in the app library, see android.rs). */
object LtsNative {
    init {
        System.loadLibrary("lts_app_lib")
    }

    /** Scans the given files (JSON array of paths) and returns a JSON summary. */
    @JvmStatic
    external fun nativeScan(dataDir: String, pathsJson: String, allowUpdate: Boolean): String
}

const val PREFS = "lts-autoscan"
private const val WORK = "lts-autoscan"
private const val CHANNEL = "lts-alerts"

object AutoScan {
    fun configure(context: Context, enabled: Boolean, hours: Long, dataDir: String) {
        val wm = WorkManager.getInstance(context)
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("dataDir", dataDir).apply()
        if (!enabled) {
            wm.cancelUniqueWork(WORK)
            return
        }
        val constraints = Constraints.Builder().setRequiresBatteryNotLow(true).build()
        val request = PeriodicWorkRequestBuilder<ScanWorker>(hours.coerceAtLeast(6), TimeUnit.HOURS)
            .setConstraints(constraints)
            .setInitialDelay(1, TimeUnit.HOURS)
            .build()
        wm.enqueueUniquePeriodicWork(WORK, ExistingPeriodicWorkPolicy.UPDATE, request)
    }
}

/** Periodic background scan of all user-installed apps – runs without the UI. */
class ScanWorker(context: Context, params: WorkerParameters) : Worker(context, params) {

    override fun doWork(): Result {
        val ctx = applicationContext
        val prefs = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val dataDir = prefs.getString("dataDir", null) ?: return Result.success()
        val pm = ctx.packageManager

        @Suppress("DEPRECATION")
        val apps = pm.getInstalledApplications(0).filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 }
        val owners = HashMap<String, String>()
        val paths = JSONArray()
        for (ai in apps) {
            val label = pm.getApplicationLabel(ai).toString()
            val files = listOfNotNull(ai.sourceDir) + (ai.splitSourceDirs?.toList() ?: emptyList())
            for (f in files) {
                paths.put(f)
                owners[f] = label
            }
        }

        // refresh signatures only on Wi-Fi / unmetered networks
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val allowUpdate = cm.activeNetwork != null && !cm.isActiveNetworkMetered

        val summary = try {
            JSONObject(LtsNative.nativeScan(dataDir, paths.toString(), allowUpdate))
        } catch (e: Throwable) {
            return Result.retry()
        }
        val hits = LinkedHashSet<String>()
        val detections = summary.optJSONArray("detections") ?: JSONArray()
        for (i in 0 until detections.length()) {
            val d = detections.getJSONObject(i)
            val kind = d.optString("kind")
            if (kind == "signature" || kind == "rule") {
                hits.add(owners[d.optString("path")] ?: d.optString("path"))
            }
        }
        if (hits.isNotEmpty()) notify(ctx, hits.toList())
        prefs.edit().putLong("lastRun", System.currentTimeMillis()).apply()
        return Result.success()
    }

    private fun notify(ctx: Context, apps: List<String>) {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) return
        val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26 && nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "LTS", NotificationManager.IMPORTANCE_HIGH))
        }
        val launch = ctx.packageManager.getLaunchIntentForPackage(ctx.packageName)
        val pending = launch?.let {
            PendingIntent.getActivity(ctx, 0, it, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        }
        val n = NotificationCompat.Builder(ctx, CHANNEL)
            .setSmallIcon(ctx.applicationInfo.icon)
            .setContentTitle("LTS: ${apps.size} ⚠")
            .setContentText(apps.joinToString(", "))
            .setStyle(NotificationCompat.BigTextStyle().bigText(apps.joinToString("\n")))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .apply { if (pending != null) setContentIntent(pending) }
            .build()
        NotificationManagerCompat.from(ctx).notify(4711, n)
    }
}
