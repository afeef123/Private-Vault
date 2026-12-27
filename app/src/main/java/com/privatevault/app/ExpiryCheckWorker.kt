package com.privatevault.app

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.work.Worker
import androidx.work.WorkerParameters
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.Calendar

class ExpiryCheckWorker(
    appContext: Context,
    params: WorkerParameters
) : Worker(appContext, params) {

    override fun doWork(): Result {
        return runCatching {
            val vaultDir = File(applicationContext.filesDir, "vault")
            val indexFile = File(vaultDir, "reminder_index.enc")
            val legacyVaultFile = File(vaultDir, "vault_store.enc")

            val hideSensitive: Boolean
            val items: JSONArray

            if (indexFile.exists()) {
                val res = CryptoHelper.loadAtomicEncrypted(indexFile)
                val idxJson = (res as? CryptoHelper.LoadResult.Ok)?.plainText ?: return Result.success()
                val idxRoot = JSONObject(idxJson)
                hideSensitive = idxRoot.optBoolean("hideSensitiveNotif", true)
                items = idxRoot.optJSONArray("items") ?: JSONArray()
            } else if (legacyVaultFile.exists()) {
                // Backward-compatible fallback only when reminder index has not been written yet
                val res = CryptoHelper.loadAtomicEncrypted(legacyVaultFile)
                val jsonText = (res as? CryptoHelper.LoadResult.Ok)?.plainText ?: return Result.success()
                val root = JSONObject(jsonText)
                hideSensitive = root.optBoolean("hideSensitiveNotif", true)
                items = root.optJSONArray("cards") ?: JSONArray()
            } else {
                return Result.success()
            }

            val now = Calendar.getInstance()
            val expiringTitles = mutableListOf<String>()
            val expiredCount = intArrayOf(0)

            for (i in 0 until items.length()) {
                val c = items.optJSONObject(i) ?: continue
                val expiry = c.optString("expiry", "").trim()
                if (expiry.isBlank() || expiry.equals("No Expiry", ignoreCase = true)) continue

                val daysLeft = estimateDaysUntilExpiry(now, expiry) ?: continue
                val leadDays = c.optInt("leadDays", 30).coerceIn(1, 365)

                if (daysLeft < 0) {
                    expiredCount[0]++
                    expiringTitles.add(c.optString("title", "Document"))
                } else if (daysLeft in 0..leadDays) {
                    expiringTitles.add(c.optString("title", "Document"))
                }
            }

            if (expiringTitles.isNotEmpty()) {
                postReminder(expiringTitles, expiredCount[0], hideSensitive)
            }
            Result.success()
        }.getOrDefault(Result.success())
    }

    companion object {
        internal fun estimateDaysUntilExpiry(now: Calendar, rawDate: String): Int? {
            val parts = rawDate.split("/", "-")
            val target: Calendar = when (parts.size) {
                2 -> {
                    // MM/YY or MM/YYYY
                    val month = parts[0].toIntOrNull()?.takeIf { it in 1..12 } ?: return null
                    val rawYear = parts[1].toIntOrNull() ?: return null
                    val year = if (rawYear < 100) 2000 + rawYear else rawYear
                    Calendar.getInstance().apply {
                        isLenient = false
                        clear()
                        set(year, month - 1, 1, 0, 0, 0)
                        set(Calendar.DAY_OF_MONTH, getActualMaximum(Calendar.DAY_OF_MONTH))
                    }
                }
                3 -> {
                    // DD/MM/YYYY
                    val day = parts[0].toIntOrNull()?.takeIf { it in 1..31 } ?: return null
                    val month = parts[1].toIntOrNull()?.takeIf { it in 1..12 } ?: return null
                    val rawYear = parts[2].toIntOrNull() ?: return null
                    val year = if (rawYear < 100) 2000 + rawYear else rawYear
                    runCatching {
                        Calendar.getInstance().apply {
                            isLenient = false
                            clear()
                            set(year, month - 1, day, 0, 0, 0)
                            timeInMillis // trigger strict validation
                        }
                    }.getOrNull() ?: return null
                }
                else -> return null
            }
            val today = Calendar.getInstance().apply {
                val y = now.get(Calendar.YEAR)
                val m = now.get(Calendar.MONTH)
                val d = now.get(Calendar.DAY_OF_MONTH)
                clear()
                set(y, m, d, 0, 0, 0)
            }
            val diffMs = target.timeInMillis - today.timeInMillis
            return Math.floor(diffMs.toDouble() / (1000.0 * 60.0 * 60.0 * 24.0)).toInt()
        }
    }

    private fun postReminder(titles: List<String>, expiredCount: Int, hideSensitive: Boolean) {
        val channelId = "private_vault_reminders"
        val nm = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (!androidx.core.app.NotificationManagerCompat.from(applicationContext).areNotificationsEnabled()) {
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                channelId,
                "Expiry & Security Reminders",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Offline reminders for document renewals and backups"
                lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
            }
            nm.createNotificationChannel(ch)
        }

        val body = if (hideSensitive) {
            "${titles.size} document${if (titles.size > 1) "s need" else " needs"} attention. Unlock Private Vault to view."
        } else {
            val prefix = if (expiredCount > 0) "Renewal / Expired: " else "Expiring soon: "
            prefix + titles.joinToString(", ")
        }

        val notif = NotificationCompat.Builder(applicationContext, channelId)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("Private Vault")
            .setContentText(body)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setAutoCancel(true)
            .build()

        nm.notify(4011, notif)
    }
}
