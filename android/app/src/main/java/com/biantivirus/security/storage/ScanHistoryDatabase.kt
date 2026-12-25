package com.biantivirus.security.storage

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.biantivirus.security.model.ScanResult
import com.biantivirus.security.model.ScanVerdict
import com.biantivirus.security.model.ThreatSeverity

data class CachedAppScanRecord(
    val packageName: String,
    val versionCode: Long,
    val lastUpdateTime: Long,
    val apkSha256: String,
    val signingCertSha256: String,
    val classification: String,
    val verdict: String,
    val confidenceScore: Int,
    val threatName: String?,
    val matchedRulesCsv: String,
    val summary: String,
    val forensicNote: String,
    val cachedAtMs: Long
)

data class ScanSessionRecord(
    val sessionId: String,
    val startedAt: Long,
    val completedAt: Long,
    val scanType: String,
    val status: String,
    val totalItems: Int,
    val scannedItems: Int,
    val threatCount: Int,
    val cautionCount: Int,
    val totalBytes: Long
)

data class FalsePositiveReportRecord(
    val id: Long,
    val packageName: String,
    val certSha256: String,
    val reason: String,
    val matchedRules: String,
    val createdAt: Long,
    val status: String
)

class ScanHistoryDatabase(context: Context) : SQLiteOpenHelper(context, DATABASE_NAME, null, DATABASE_VERSION) {

    companion object {
        private const val DATABASE_NAME = "bi_antivirus_history.db"
        private const val DATABASE_VERSION = 2

        private const val TABLE_HISTORY = "scan_history"
        private const val COL_ID = "id"
        private const val COL_SCAN_ID = "scan_id"
        private const val COL_SESSION_ID = "session_id"
        private const val COL_TIMESTAMP = "timestamp"
        private const val COL_FILE_NAME = "file_name"
        private const val COL_FILE_PATH = "file_path"
        private const val COL_FILE_SIZE = "file_size"
        private const val COL_SHA256 = "sha256"
        private const val COL_VERDICT = "verdict"
        private const val COL_THREAT_NAME = "threat_name"
        private const val COL_SEVERITY = "severity"

        private const val TABLE_APP_CACHE = "app_scan_cache"
        private const val TABLE_SESSIONS = "scan_sessions"
        private const val TABLE_FP_REPORTS = "false_positive_reports"
    }

    override fun onCreate(db: SQLiteDatabase) {
        val createSql = """
            CREATE TABLE IF NOT EXISTS $TABLE_HISTORY (
                $COL_ID INTEGER PRIMARY KEY AUTOINCREMENT,
                $COL_SCAN_ID TEXT UNIQUE,
                $COL_SESSION_ID TEXT DEFAULT '',
                $COL_TIMESTAMP INTEGER,
                $COL_FILE_NAME TEXT,
                $COL_FILE_PATH TEXT,
                $COL_FILE_SIZE INTEGER,
                $COL_SHA256 TEXT,
                $COL_VERDICT TEXT,
                $COL_THREAT_NAME TEXT,
                $COL_SEVERITY TEXT
            )
        """.trimIndent()
        db.execSQL(createSql)
        createV2Tables(db)
    }

    private fun createV2Tables(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS $TABLE_APP_CACHE (
                package_name TEXT PRIMARY KEY,
                version_code INTEGER NOT NULL,
                last_update_time INTEGER NOT NULL,
                apk_sha256 TEXT NOT NULL,
                signing_cert_sha256 TEXT NOT NULL,
                classification TEXT NOT NULL,
                verdict TEXT NOT NULL,
                confidence_score INTEGER NOT NULL,
                threat_name TEXT,
                matched_rules_csv TEXT NOT NULL,
                summary TEXT NOT NULL,
                forensic_note TEXT NOT NULL,
                cached_at_ms INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS $TABLE_SESSIONS (
                session_id TEXT PRIMARY KEY,
                started_at INTEGER NOT NULL,
                completed_at INTEGER NOT NULL,
                scan_type TEXT NOT NULL,
                status TEXT NOT NULL,
                total_items INTEGER NOT NULL,
                scanned_items INTEGER NOT NULL,
                threat_count INTEGER NOT NULL,
                caution_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS $TABLE_FP_REPORTS (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name TEXT NOT NULL,
                cert_sha256 TEXT NOT NULL,
                reason TEXT NOT NULL,
                matched_rules TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                status TEXT NOT NULL
            )
            """.trimIndent()
        )
    }

    internal fun getMigrationStatements(oldVersion: Int): List<String> {
        if (oldVersion >= 2) return emptyList()
        return listOf(
            "ALTER TABLE $TABLE_HISTORY ADD COLUMN $COL_SESSION_ID TEXT DEFAULT ''",
            """
            CREATE TABLE IF NOT EXISTS $TABLE_APP_CACHE (
                package_name TEXT PRIMARY KEY,
                version_code INTEGER NOT NULL,
                last_update_time INTEGER NOT NULL,
                apk_sha256 TEXT NOT NULL,
                signing_cert_sha256 TEXT NOT NULL,
                classification TEXT NOT NULL,
                verdict TEXT NOT NULL,
                confidence_score INTEGER NOT NULL,
                threat_name TEXT,
                matched_rules_csv TEXT NOT NULL,
                summary TEXT NOT NULL,
                forensic_note TEXT NOT NULL,
                cached_at_ms INTEGER NOT NULL
            )
            """.trimIndent(),
            """
            CREATE TABLE IF NOT EXISTS $TABLE_SESSIONS (
                session_id TEXT PRIMARY KEY,
                started_at INTEGER NOT NULL,
                completed_at INTEGER NOT NULL,
                scan_type TEXT NOT NULL,
                status TEXT NOT NULL,
                total_items INTEGER NOT NULL,
                scanned_items INTEGER NOT NULL,
                threat_count INTEGER NOT NULL,
                caution_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL
            )
            """.trimIndent(),
            """
            CREATE TABLE IF NOT EXISTS $TABLE_FP_REPORTS (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                package_name TEXT NOT NULL,
                cert_sha256 TEXT NOT NULL,
                reason TEXT NOT NULL,
                matched_rules TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                status TEXT NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
        // Safe non-destructive migration: preserve existing scan_history rows.
        for (sql in getMigrationStatements(oldVersion)) {
            try {
                db.execSQL(sql)
            } catch (_: Exception) {
                // Column/table may already exist on fresh/migrated schema
            }
        }
    }

    fun recordScan(result: ScanResult, sessionId: String = ""): Long {
        val db = writableDatabase
        val values = ContentValues().apply {
            put(COL_SCAN_ID, result.scanId)
            put(COL_SESSION_ID, sessionId)
            put(COL_TIMESTAMP, result.timestamp)
            put(COL_FILE_NAME, result.fileName)
            put(COL_FILE_PATH, result.filePath)
            put(COL_FILE_SIZE, result.fileSize)
            put(COL_SHA256, result.sha256)
            put(COL_VERDICT, result.verdict.name)
            put(COL_THREAT_NAME, result.threatName ?: "")
            put(COL_SEVERITY, result.severity.name)
        }
        return db.insertWithOnConflict(TABLE_HISTORY, null, values, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getRecentScans(limit: Int = 50): List<ScanResult> {
        val list = mutableListOf<ScanResult>()
        val db = readableDatabase
        val cursor = db.query(
            TABLE_HISTORY,
            null,
            null,
            null,
            null,
            null,
            "$COL_TIMESTAMP DESC",
            limit.toString()
        )

        cursor.use { c ->
            while (c.moveToNext()) {
                val scanId = c.getString(c.getColumnIndexOrThrow(COL_SCAN_ID))
                val timestamp = c.getLong(c.getColumnIndexOrThrow(COL_TIMESTAMP))
                val fileName = c.getString(c.getColumnIndexOrThrow(COL_FILE_NAME))
                val filePath = c.getString(c.getColumnIndexOrThrow(COL_FILE_PATH))
                val fileSize = c.getLong(c.getColumnIndexOrThrow(COL_FILE_SIZE))
                val sha256 = c.getString(c.getColumnIndexOrThrow(COL_SHA256))
                val verdictStr = c.getString(c.getColumnIndexOrThrow(COL_VERDICT))
                val threatName = c.getString(c.getColumnIndexOrThrow(COL_THREAT_NAME))
                val severityStr = c.getString(c.getColumnIndexOrThrow(COL_SEVERITY))

                val verdict = try { ScanVerdict.valueOf(verdictStr) } catch (e: Exception) { ScanVerdict.CLEAN }
                val severity = try { ThreatSeverity.valueOf(severityStr) } catch (e: Exception) { ThreatSeverity.NONE }

                list.add(
                    ScanResult(
                        scanId = scanId,
                        timestamp = timestamp,
                        fileName = fileName,
                        filePath = filePath,
                        fileSize = fileSize,
                        sha256 = sha256,
                        md5 = "",
                        entropy = 0.0,
                        verdict = verdict,
                        threatName = threatName.ifBlank { null },
                        severity = severity
                    )
                )
            }
        }
        return list
    }

    fun getScansForSession(sessionId: String): List<ScanResult> {
        val list = mutableListOf<ScanResult>()
        val db = readableDatabase
        val cursor = db.query(
            TABLE_HISTORY,
            null,
            "$COL_SESSION_ID = ?",
            arrayOf(sessionId),
            null,
            null,
            "$COL_TIMESTAMP DESC"
        )
        cursor.use { c ->
            while (c.moveToNext()) {
                val verdictStr = c.getString(c.getColumnIndexOrThrow(COL_VERDICT))
                val severityStr = c.getString(c.getColumnIndexOrThrow(COL_SEVERITY))
                list.add(
                    ScanResult(
                        scanId = c.getString(c.getColumnIndexOrThrow(COL_SCAN_ID)),
                        timestamp = c.getLong(c.getColumnIndexOrThrow(COL_TIMESTAMP)),
                        fileName = c.getString(c.getColumnIndexOrThrow(COL_FILE_NAME)),
                        filePath = c.getString(c.getColumnIndexOrThrow(COL_FILE_PATH)),
                        fileSize = c.getLong(c.getColumnIndexOrThrow(COL_FILE_SIZE)),
                        sha256 = c.getString(c.getColumnIndexOrThrow(COL_SHA256)),
                        md5 = "",
                        entropy = 0.0,
                        verdict = try { ScanVerdict.valueOf(verdictStr) } catch (_: Exception) { ScanVerdict.CLEAN },
                        threatName = c.getString(c.getColumnIndexOrThrow(COL_THREAT_NAME)).ifBlank { null },
                        severity = try { ThreatSeverity.valueOf(severityStr) } catch (_: Exception) { ThreatSeverity.NONE }
                    )
                )
            }
        }
        return list
    }

    fun recordScanSession(session: ScanSessionRecord): Long {
        val values = ContentValues().apply {
            put("session_id", session.sessionId)
            put("started_at", session.startedAt)
            put("completed_at", session.completedAt)
            put("scan_type", session.scanType)
            put("status", session.status)
            put("total_items", session.totalItems)
            put("scanned_items", session.scannedItems)
            put("threat_count", session.threatCount)
            put("caution_count", session.cautionCount)
            put("total_bytes", session.totalBytes)
        }
        return writableDatabase.insertWithOnConflict(TABLE_SESSIONS, null, values, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun getScanSessions(limit: Int = 50): List<ScanSessionRecord> {
        val list = mutableListOf<ScanSessionRecord>()
        val cursor = readableDatabase.query(
            TABLE_SESSIONS,
            null,
            null,
            null,
            null,
            null,
            "started_at DESC",
            limit.toString()
        )
        cursor.use { c ->
            while (c.moveToNext()) {
                list.add(
                    ScanSessionRecord(
                        sessionId = c.getString(c.getColumnIndexOrThrow("session_id")),
                        startedAt = c.getLong(c.getColumnIndexOrThrow("started_at")),
                        completedAt = c.getLong(c.getColumnIndexOrThrow("completed_at")),
                        scanType = c.getString(c.getColumnIndexOrThrow("scan_type")),
                        status = c.getString(c.getColumnIndexOrThrow("status")),
                        totalItems = c.getInt(c.getColumnIndexOrThrow("total_items")),
                        scannedItems = c.getInt(c.getColumnIndexOrThrow("scanned_items")),
                        threatCount = c.getInt(c.getColumnIndexOrThrow("threat_count")),
                        cautionCount = c.getInt(c.getColumnIndexOrThrow("caution_count")),
                        totalBytes = c.getLong(c.getColumnIndexOrThrow("total_bytes"))
                    )
                )
            }
        }
        return list
    }

    fun getCachedAppScan(
        packageName: String,
        versionCode: Long,
        lastUpdateTime: Long,
        apkSha256: String,
        signingCertSha256: String
    ): CachedAppScanRecord? {
        val cursor = readableDatabase.query(
            TABLE_APP_CACHE,
            null,
            "package_name = ? AND version_code = ? AND last_update_time = ? AND apk_sha256 = ? AND signing_cert_sha256 = ?",
            arrayOf(packageName, versionCode.toString(), lastUpdateTime.toString(), apkSha256, signingCertSha256),
            null,
            null,
            null,
            "1"
        )
        cursor.use { c ->
            if (!c.moveToFirst()) return null
            return CachedAppScanRecord(
                packageName = c.getString(c.getColumnIndexOrThrow("package_name")),
                versionCode = c.getLong(c.getColumnIndexOrThrow("version_code")),
                lastUpdateTime = c.getLong(c.getColumnIndexOrThrow("last_update_time")),
                apkSha256 = c.getString(c.getColumnIndexOrThrow("apk_sha256")),
                signingCertSha256 = c.getString(c.getColumnIndexOrThrow("signing_cert_sha256")),
                classification = c.getString(c.getColumnIndexOrThrow("classification")),
                verdict = c.getString(c.getColumnIndexOrThrow("verdict")),
                confidenceScore = c.getInt(c.getColumnIndexOrThrow("confidence_score")),
                threatName = c.getString(c.getColumnIndexOrThrow("threat_name"))?.ifBlank { null },
                matchedRulesCsv = c.getString(c.getColumnIndexOrThrow("matched_rules_csv")),
                summary = c.getString(c.getColumnIndexOrThrow("summary")),
                forensicNote = c.getString(c.getColumnIndexOrThrow("forensic_note")),
                cachedAtMs = c.getLong(c.getColumnIndexOrThrow("cached_at_ms"))
            )
        }
    }

    fun putCachedAppScan(record: CachedAppScanRecord) {
        val values = ContentValues().apply {
            put("package_name", record.packageName)
            put("version_code", record.versionCode)
            put("last_update_time", record.lastUpdateTime)
            put("apk_sha256", record.apkSha256)
            put("signing_cert_sha256", record.signingCertSha256)
            put("classification", record.classification)
            put("verdict", record.verdict)
            put("confidence_score", record.confidenceScore)
            put("threat_name", record.threatName ?: "")
            put("matched_rules_csv", record.matchedRulesCsv)
            put("summary", record.summary)
            put("forensic_note", record.forensicNote)
            put("cached_at_ms", record.cachedAtMs)
        }
        writableDatabase.insertWithOnConflict(TABLE_APP_CACHE, null, values, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun invalidateAppScanCache(packageName: String) {
        writableDatabase.delete(TABLE_APP_CACHE, "package_name = ?", arrayOf(packageName))
    }

    fun clearAppScanCache() {
        writableDatabase.delete(TABLE_APP_CACHE, null, null)
    }

    fun recordFalsePositiveReport(
        packageName: String,
        certSha256: String,
        reason: String,
        matchedRules: String
    ): Long {
        val values = ContentValues().apply {
            put("package_name", packageName)
            put("cert_sha256", certSha256)
            put("reason", reason)
            put("matched_rules", matchedRules)
            put("created_at", System.currentTimeMillis())
            put("status", "QUEUED_LOCAL")
        }
        return writableDatabase.insert(TABLE_FP_REPORTS, null, values)
    }

    fun getFalsePositiveReports(limit: Int = 50): List<FalsePositiveReportRecord> {
        val list = mutableListOf<FalsePositiveReportRecord>()
        val cursor = readableDatabase.query(
            TABLE_FP_REPORTS,
            null,
            null,
            null,
            null,
            null,
            "created_at DESC",
            limit.toString()
        )
        cursor.use { c ->
            while (c.moveToNext()) {
                list.add(
                    FalsePositiveReportRecord(
                        id = c.getLong(c.getColumnIndexOrThrow("id")),
                        packageName = c.getString(c.getColumnIndexOrThrow("package_name")),
                        certSha256 = c.getString(c.getColumnIndexOrThrow("cert_sha256")),
                        reason = c.getString(c.getColumnIndexOrThrow("reason")),
                        matchedRules = c.getString(c.getColumnIndexOrThrow("matched_rules")),
                        createdAt = c.getLong(c.getColumnIndexOrThrow("created_at")),
                        status = c.getString(c.getColumnIndexOrThrow("status"))
                    )
                )
            }
        }
        return list
    }

    fun clearHistory() {
        writableDatabase.delete(TABLE_HISTORY, null, null)
        writableDatabase.delete(TABLE_SESSIONS, null, null)
    }
}
