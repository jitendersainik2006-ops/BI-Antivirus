package com.biantivirus.security

import android.app.Application
import com.biantivirus.security.core.AppScannerEngine
import com.biantivirus.security.core.ArchiveInspector
import com.biantivirus.security.core.OEMBackgroundManager
import com.biantivirus.security.core.PrivacyAuditor
import com.biantivirus.security.core.QuarantineManager
import com.biantivirus.security.core.ScannerEngine
import com.biantivirus.security.core.SecurityScoreEngine
import com.biantivirus.security.core.SignatureDatabase
import com.biantivirus.security.storage.PreferencesManager
import com.biantivirus.security.storage.ScanHistoryDatabase

class BIAntivirusApp : Application() {

    lateinit var signatureDatabase: SignatureDatabase
        private set

    lateinit var scannerEngine: ScannerEngine
        private set

    lateinit var appScannerEngine: AppScannerEngine
        private set

    lateinit var quarantineManager: QuarantineManager
        private set

    lateinit var historyDatabase: ScanHistoryDatabase
        private set

    lateinit var preferencesManager: PreferencesManager
        private set

    lateinit var privacyAuditor: PrivacyAuditor
        private set

    lateinit var archiveInspector: ArchiveInspector
        private set

    lateinit var oemBackgroundManager: OEMBackgroundManager
        private set

    lateinit var securityScoreEngine: SecurityScoreEngine
        private set

    lateinit var licenseManager: com.biantivirus.security.core.LicenseManager
        private set

    lateinit var trustedAppsStore: com.biantivirus.security.storage.TrustedAppsStore
        private set

    override fun onCreate() {
        super.onCreate()
        instance = this

        preferencesManager = PreferencesManager(this)
        trustedAppsStore = com.biantivirus.security.storage.TrustedAppsStore(this)
        historyDatabase = ScanHistoryDatabase(this)
        quarantineManager = QuarantineManager(this)
        licenseManager = com.biantivirus.security.core.LicenseManager(this)

        signatureDatabase = SignatureDatabase(this)
        signatureDatabase.loadSignatures()

        scannerEngine = ScannerEngine(
            signatureDb = signatureDatabase,
            quarantineManager = quarantineManager,
            historyDb = historyDatabase
        )

        appScannerEngine = AppScannerEngine(
            context = this,
            signatureDb = signatureDatabase,
            historyDb = historyDatabase,
            trustedAppsStore = trustedAppsStore
        )

        privacyAuditor = PrivacyAuditor(this)
        archiveInspector = ArchiveInspector()
        oemBackgroundManager = OEMBackgroundManager(this)
        securityScoreEngine = SecurityScoreEngine()
    }

    companion object {
        lateinit var instance: BIAntivirusApp
            private set
    }
}
