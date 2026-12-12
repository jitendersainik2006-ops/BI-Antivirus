package com.biantivirus.security.service

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.biantivirus.security.R
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Foreground service used ONLY to keep a user-initiated scan alive if the user backgrounds the app.
 * Never auto-starts scans; stops immediately upon scan completion or user cancellation.
 */
class ScanForegroundService : Service() {

    companion object {
        const val CHANNEL_ID = "bi_antivirus_scan_progress"
        const val NOTIFICATION_ID = 27301
        const val ACTION_START_SCAN = "com.biantivirus.security.scan.START"
        const val ACTION_UPDATE_PROGRESS = "com.biantivirus.security.scan.UPDATE"
        const val ACTION_STOP_SCAN = "com.biantivirus.security.scan.STOP"
        const val ACTION_CANCEL_FROM_NOTIFICATION = "com.biantivirus.security.scan.CANCEL_NOTIF"

        const val EXTRA_PROGRESS_PERCENT = "progress_percent"
        const val EXTRA_STATUS_TEXT = "status_text"

        private val _cancelRequested = MutableStateFlow(false)
        val cancelRequested: StateFlow<Boolean> = _cancelRequested

        fun resetCancelFlag() {
            _cancelRequested.value = false
        }

        fun startScanNotification(context: Context, statusText: String) {
            resetCancelFlag()
            val intent = Intent(context, ScanForegroundService::class.java).apply {
                action = ACTION_START_SCAN
                putExtra(EXTRA_STATUS_TEXT, statusText)
                putExtra(EXTRA_PROGRESS_PERCENT, 0)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun updateProgress(context: Context, percent: Int, statusText: String) {
            val intent = Intent(context, ScanForegroundService::class.java).apply {
                action = ACTION_UPDATE_PROGRESS
                putExtra(EXTRA_PROGRESS_PERCENT, percent)
                putExtra(EXTRA_STATUS_TEXT, statusText)
            }
            context.startService(intent)
        }

        fun stopScanNotification(context: Context) {
            val intent = Intent(context, ScanForegroundService::class.java).apply {
                action = ACTION_STOP_SCAN
            }
            context.startService(intent)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_SCAN -> {
                val text = intent.getStringExtra(EXTRA_STATUS_TEXT) ?: "Scanning..."
                val pct = intent.getIntExtra(EXTRA_PROGRESS_PERCENT, 0)
                startForeground(NOTIFICATION_ID, buildNotification(pct, text))
            }
            ACTION_UPDATE_PROGRESS -> {
                val text = intent.getStringExtra(EXTRA_STATUS_TEXT) ?: "Scanning..."
                val pct = intent.getIntExtra(EXTRA_PROGRESS_PERCENT, 0)
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.notify(NOTIFICATION_ID, buildNotification(pct, text))
            }
            ACTION_CANCEL_FROM_NOTIFICATION -> {
                _cancelRequested.value = true
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            ACTION_STOP_SCAN -> {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID,
                "User-Initiated Scan Progress",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Displays progress only while a user-initiated antivirus scan is running."
            }
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(percent: Int, statusText: String): android.app.Notification {
        val cancelIntent = Intent(this, ScanForegroundService::class.java).apply {
            action = ACTION_CANCEL_FROM_NOTIFICATION
        }
        val cancelPendingIntent = PendingIntent.getService(
            this,
            0,
            cancelIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_black_intel_emblem)
            .setContentTitle("BI Antivirus Scan ($percent%)")
            .setContentText(statusText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(100, percent.coerceIn(0, 100), false)
            .addAction(0, "Cancel Scan", cancelPendingIntent)
            .build()
    }
}
