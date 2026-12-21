package com.omnivoice.spoke

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.Call
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.TlsVersion
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.URI
import java.security.MessageDigest
import java.util.concurrent.TimeUnit
import kotlin.coroutines.coroutineContext

data class AppReleaseInfo(
    val tagName: String,
    val versionName: String,
    val title: String,
    val releaseNotes: String,
    val releasePageUrl: String,
    val apkAssetName: String,
    val apkDownloadUrl: String,
    val apkSizeBytes: Long,
    val checksumAssetUrl: String?,
)

sealed class UpdateCheckOutcome {
    data class UpdateAvailable(
        val release: AppReleaseInfo,
        val installedVersionName: String,
        val installedVersionCode: Int,
    ) : UpdateCheckOutcome()

    data class UpToDate(
        val installedVersionName: String,
        val latestVersionName: String,
    ) : UpdateCheckOutcome()

    data class Failed(val reason: String) : UpdateCheckOutcome()
}

data class DownloadProgress(
    val stepIndex: Int,
    val stepTotal: Int,
    val stageLabel: String,
    val bytesRead: Long,
    val totalBytes: Long,
    val percent: Int,
)

sealed class InstallPreparationResult {
    data class ReadyToInstall(
        val apkFile: File,
        val sha256Digest: String,
        val checksumVerified: Boolean,
    ) : InstallPreparationResult()

    data class PermissionRequired(
        val apkFile: File,
        val sha256Digest: String,
        val checksumVerified: Boolean,
    ) : InstallPreparationResult()

    data class SignatureConflict(
        val apkFile: File,
        val installedCertSha256: String,
        val archiveCertSha256: String,
    ) : InstallPreparationResult()

    data class Failed(val message: String) : InstallPreparationResult()
}

/**
 * Self-contained, zero-tamper GitHub Releases OTA updater for the OMNI-VOICE Android Spoke.
 *
 * Security controls:
 * - Strict GitHub HTTPS host allowlist with manual validated redirect resolution (`followRedirects(false)`).
 * - Full streaming SHA-256 verification against release `SHA256SUMS.txt` when attached.
 * - Pre-install `GET_SIGNING_CERTIFICATES` continuity check to prevent broken cross-key upgrades.
 * - Scoped internal `FileProvider` URI (`cacheDir/updates/`) with zero external storage permissions.
 */
object AppUpdateManager {

    private const val RELEASES_LATEST_API =
        "https://api.github.com/repos/smukulsaini369090-hub/OMNI-VOICE/releases/latest"
    private const val UPDATES_SUBDIR = "updates"
    private const val UPDATE_APK_FILENAME = "omni-voice-update.apk"
    private const val MAX_REDIRECT_HOPS = 5

    private val ALLOWED_EXACT_HOSTS = setOf(
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    )

    suspend fun checkForUpdate(
        installedVersionName: String = BuildConfig.VERSION_NAME,
        installedVersionCode: Int = BuildConfig.VERSION_CODE,
    ): UpdateCheckOutcome = withContext(Dispatchers.IO) {
        val client = buildSafeUpdateClient()
        try {
            val releaseJson = executeAllowedGetText(
                client = client,
                url = RELEASES_LATEST_API,
                acceptHeader = "application/vnd.github+json",
            )
            val parsed = parseReleaseJson(releaseJson)
                ?: return@withContext UpdateCheckOutcome.Failed(
                    "Latest GitHub release does not publish an Android APK asset yet.",
                )
            if (isNewerRelease(parsed.versionName, installedVersionName, installedVersionCode)) {
                UpdateCheckOutcome.UpdateAvailable(
                    release = parsed,
                    installedVersionName = installedVersionName,
                    installedVersionCode = installedVersionCode,
                )
            } else {
                UpdateCheckOutcome.UpToDate(
                    installedVersionName = installedVersionName,
                    latestVersionName = parsed.versionName,
                )
            }
        } catch (err: Exception) {
            UpdateCheckOutcome.Failed(err.message ?: err.javaClass.simpleName)
        } finally {
            shutdownClientQuietly(client)
        }
    }

    suspend fun downloadAndVerifyUpdate(
        context: Context,
        release: AppReleaseInfo,
        onProgress: (DownloadProgress) -> Unit,
        onActiveCallChanged: (Call?) -> Unit = {},
    ): InstallPreparationResult = withContext(Dispatchers.IO) {
        if (!isAllowedGithubUpdateUrl(release.apkDownloadUrl)) {
            return@withContext InstallPreparationResult.Failed(
                "Blocked untrusted APK download host.",
            )
        }

        val updatesDir = File(context.cacheDir, UPDATES_SUBDIR).apply { mkdirs() }
        // Purge stale APKs before downloading so internal cache never accumulates bloat.
        updatesDir.listFiles()?.forEach { old ->
            runCatching { old.delete() }
        }
        val partFile = File(updatesDir, "$UPDATE_APK_FILENAME.part")
        val finalApkFile = File(updatesDir, UPDATE_APK_FILENAME)

        val client = buildSafeUpdateClient(readTimeoutSeconds = 90L)
        try {
            onProgress(
                DownloadProgress(
                    stepIndex = 1,
                    stepTotal = 3,
                    stageLabel = "Downloading v${release.versionName} APK...",
                    bytesRead = 0L,
                    totalBytes = release.apkSizeBytes,
                    percent = 0,
                ),
            )

            val sumsUrl = release.checksumAssetUrl
            if (!hasRequiredIntegrityManifest(release) || sumsUrl == null) {
                return@withContext InstallPreparationResult.Failed(
                    "Release is missing SHA256SUMS.txt integrity manifest; aborted.",
                )
            }
            val expectedDigest = runCatching {
                val rawSums = executeAllowedGetText(client, sumsUrl, "text/plain")
                extractExpectedSha256(rawSums, release.apkAssetName)
            }.getOrNull()
            if (expectedDigest == null) {
                return@withContext InstallPreparationResult.Failed(
                    "SHA256SUMS.txt missing checksum entry for ${release.apkAssetName}; aborted.",
                )
            }

            val computedSha256 = downloadAllowedFileWithSha256(
                client = client,
                startUrl = release.apkDownloadUrl,
                destPartFile = partFile,
                declaredSize = release.apkSizeBytes,
                onProgress = onProgress,
                onActiveCallChanged = onActiveCallChanged,
            )

            coroutineContext.ensureActive()

            onProgress(
                DownloadProgress(
                    stepIndex = 2,
                    stepTotal = 3,
                    stageLabel = "Verifying SHA-256 & signing certificate...",
                    bytesRead = partFile.length(),
                    totalBytes = partFile.length(),
                    percent = 100,
                ),
            )

            if (!expectedDigest.equals(computedSha256, ignoreCase = true)) {
                runCatching { partFile.delete() }
                return@withContext InstallPreparationResult.Failed(
                    "SHA-256 verification failed! Downloaded APK did not match official release checksum.",
                )
            }

            if (finalApkFile.exists()) {
                finalApkFile.delete()
            }
            if (!partFile.renameTo(finalApkFile)) {
                partFile.copyTo(finalApkFile, overwrite = true)
                partFile.delete()
            }

            return@withContext evaluateInstallReadiness(
                context = context,
                apkFile = finalApkFile,
                sha256Digest = computedSha256,
                checksumVerified = true,
            )
        } catch (err: Exception) {
            runCatching { partFile.delete() }
            return@withContext InstallPreparationResult.Failed(
                err.message ?: err.javaClass.simpleName,
            )
        } finally {
            onActiveCallChanged(null)
            shutdownClientQuietly(client)
        }
    }

    fun evaluateInstallReadiness(
        context: Context,
        apkFile: File,
        sha256Digest: String,
        checksumVerified: Boolean,
    ): InstallPreparationResult {
        if (!apkFile.isFile || apkFile.length() < 100_000L) {
            return InstallPreparationResult.Failed("Downloaded APK file is missing or incomplete.")
        }
        val pm = context.packageManager
        val archiveInfo = getArchiveSigningPackageInfo(pm, apkFile)
            ?: return InstallPreparationResult.Failed("Unable to parse Android package archive metadata.")
        if (archiveInfo.packageName != context.packageName) {
            runCatching { apkFile.delete() }
            return InstallPreparationResult.Failed(
                "Downloaded APK package ID (${archiveInfo.packageName}) mismatches ${context.packageName}.",
            )
        }

        val installedCert = readInstalledSigningCertSha256(context)
        val archiveCert = extractSigningCertSha256(archiveInfo)
        if (!installedCert.isNullOrBlank() &&
            !archiveCert.isNullOrBlank() &&
            !installedCert.equals(archiveCert, ignoreCase = true)
        ) {
            return InstallPreparationResult.SignatureConflict(
                apkFile = apkFile,
                installedCertSha256 = installedCert,
                archiveCertSha256 = archiveCert,
            )
        }

        return if (pm.canRequestPackageInstalls()) {
            InstallPreparationResult.ReadyToInstall(
                apkFile = apkFile,
                sha256Digest = sha256Digest,
                checksumVerified = checksumVerified,
            )
        } else {
            InstallPreparationResult.PermissionRequired(
                apkFile = apkFile,
                sha256Digest = sha256Digest,
                checksumVerified = checksumVerified,
            )
        }
    }

    fun buildInstallApkIntent(context: Context, apkFile: File): Intent {
        val uri = FileProvider.getUriForFile(
            context,
            "${context.packageName}.fileprovider",
            apkFile,
        )
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    fun buildUnknownSourcesSettingsIntent(context: Context): Intent {
        return Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:${context.packageName}"),
        )
    }

    fun readInstalledSigningCertSha256(context: Context): String? {
        return runCatching {
            val pm = context.packageManager
            val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    context.packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }
            extractSigningCertSha256(pkgInfo)
        }.getOrNull()
    }

    private fun getArchiveSigningPackageInfo(pm: PackageManager, apkFile: File): android.content.pm.PackageInfo? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    apkFile.absolutePath,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkFile.absolutePath, PackageManager.GET_SIGNING_CERTIFICATES)
            }
        }.getOrNull()
    }

    private fun extractSigningCertSha256(pkgInfo: android.content.pm.PackageInfo): String? {
        val signingInfo = pkgInfo.signingInfo ?: return null
        val signers = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory
        }
        val firstCertBytes = signers?.firstOrNull()?.toByteArray() ?: return null
        val digest = MessageDigest.getInstance("SHA-256").digest(firstCertBytes)
        return digest.joinToString(":") { b -> "%02X".format(b) }
    }

    private fun buildSafeUpdateClient(readTimeoutSeconds: Long = 20L): OkHttpClient {
        val tlsSpec = ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS)
            .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
            .build()
        return OkHttpClient.Builder()
            .connectionSpecs(listOf(tlsSpec))
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(readTimeoutSeconds, TimeUnit.SECONDS)
            .writeTimeout(15, TimeUnit.SECONDS)
            .build()
    }

    private fun executeAllowedGetText(
        client: OkHttpClient,
        url: String,
        acceptHeader: String,
    ): String {
        openFollowedAllowedCall(client, url, acceptHeader).use { resp ->
            if (!resp.isSuccessful) {
                throw IOException("GitHub API returned HTTP ${resp.code}")
            }
            return resp.body?.string() ?: throw IOException("Empty GitHub response body")
        }
    }

    private suspend fun downloadAllowedFileWithSha256(
        client: OkHttpClient,
        startUrl: String,
        destPartFile: File,
        declaredSize: Long,
        onProgress: (DownloadProgress) -> Unit,
        onActiveCallChanged: (Call?) -> Unit,
    ): String {
        openFollowedAllowedCall(
            client = client,
            startUrl = startUrl,
            acceptHeader = "application/octet-stream",
            onActiveCallChanged = onActiveCallChanged,
        ).use { resp ->
            if (!resp.isSuccessful) {
                throw IOException("APK download failed with HTTP ${resp.code}")
            }
            val body = resp.body ?: throw IOException("Empty APK response body")
            val totalBytes = if (body.contentLength() > 0L) body.contentLength() else declaredSize
            val digest = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(16_384)
            var bytesRead = 0L
            var lastReportedPct = -1

            body.byteStream().use { input ->
                FileOutputStream(destPartFile).use { output ->
                    while (true) {
                        coroutineContext.ensureActive()
                        val read = input.read(buffer)
                        if (read == -1) break
                        output.write(buffer, 0, read)
                        digest.update(buffer, 0, read)
                        bytesRead += read
                        val pct = if (totalBytes > 0L) {
                            ((bytesRead * 100L) / totalBytes).toInt().coerceIn(0, 100)
                        } else {
                            0
                        }
                        if (pct != lastReportedPct || read == 0) {
                            lastReportedPct = pct
                            onProgress(
                                DownloadProgress(
                                    stepIndex = 1,
                                    stepTotal = 3,
                                    stageLabel = "Downloading APK (${formatMb(bytesRead)} / ${formatMb(totalBytes)} MB)...",
                                    bytesRead = bytesRead,
                                    totalBytes = totalBytes,
                                    percent = pct,
                                ),
                            )
                        }
                    }
                    output.fd.sync()
                }
            }
            return digest.digest().joinToString("") { b -> "%02x".format(b) }
        }
    }

    private fun openFollowedAllowedCall(
        client: OkHttpClient,
        startUrl: String,
        acceptHeader: String,
        onActiveCallChanged: (Call?) -> Unit = {},
    ): Response {
        var currentUrl = startUrl
        for (hop in 0..MAX_REDIRECT_HOPS) {
            if (!isAllowedGithubUpdateUrl(currentUrl)) {
                throw SecurityException("Blocked non-GitHub update URL host: $currentUrl")
            }
            val req = Request.Builder()
                .url(currentUrl)
                .header("Accept", acceptHeader)
                .header("User-Agent", "OMNI-VOICE-Android-Updater/${BuildConfig.VERSION_NAME}")
                .get()
                .build()
            val call = client.newCall(req)
            onActiveCallChanged(call)
            val resp = call.execute()
            if (resp.code in setOf(301, 302, 303, 307, 308)) {
                val loc = resp.header("Location").orEmpty().trim()
                resp.close()
                if (loc.isEmpty()) {
                    throw IOException("Empty redirect Location from GitHub")
                }
                val resolvedNext = runCatching {
                    URI.create(currentUrl).resolve(loc).toString()
                }.getOrNull() ?: throw IOException("Invalid redirect Location URL")
                currentUrl = resolvedNext
                continue
            }
            return resp
        }
        throw IOException("Exceeded maximum GitHub redirect hops ($MAX_REDIRECT_HOPS)")
    }

    private fun shutdownClientQuietly(client: OkHttpClient) {
        runCatching {
            client.dispatcher.executorService.shutdown()
            client.connectionPool.evictAll()
        }
    }

    private fun formatMb(bytes: Long): String {
        if (bytes <= 0L) return "0.0"
        return "%.1f".format(bytes / (1024.0 * 1024.0))
    }

    fun hasRequiredIntegrityManifest(release: AppReleaseInfo): Boolean {
        return !release.checksumAssetUrl.isNullOrBlank() &&
            isAllowedGithubUpdateUrl(release.checksumAssetUrl)
    }

    fun isAllowedGithubUpdateUrl(rawUrl: String?): Boolean {
        val trimmed = rawUrl?.trim().orEmpty()
        if (trimmed.isEmpty()) return false
        val uri = runCatching { URI.create(trimmed) }.getOrNull() ?: return false
        if (!uri.scheme.equals("https", ignoreCase = true)) return false
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return false
        if (host in ALLOWED_EXACT_HOSTS) return true
        return host.endsWith(".githubusercontent.com")
    }

    fun parseReleaseJson(rawJson: String): AppReleaseInfo? {
        val obj = runCatching { Json.parseToJsonElement(rawJson).jsonObject }.getOrNull()
            ?: return null
        if (obj["draft"]?.jsonPrimitive?.booleanOrNull == true) return null
        if (obj["prerelease"]?.jsonPrimitive?.booleanOrNull == true) return null

        val tagName = obj["tag_name"]?.jsonPrimitive?.content.orEmpty().trim()
        if (tagName.isEmpty()) return null
        val versionName = tagName.trimStart('v', 'V').trim()
        if (versionName.isEmpty()) return null

        val assets = obj["assets"]?.jsonArray ?: return null
        data class ParsedAsset(val name: String, val size: Long, val url: String)
        val validAssets = assets.mapNotNull { elem ->
            val assetObj = runCatching { elem.jsonObject }.getOrNull() ?: return@mapNotNull null
            val name = assetObj["name"]?.jsonPrimitive?.content.orEmpty().trim()
            val url = assetObj["browser_download_url"]?.jsonPrimitive?.content.orEmpty().trim()
            val size = assetObj["size"]?.jsonPrimitive?.longOrNull ?: 0L
            if (name.isEmpty() || !isAllowedGithubUpdateUrl(url)) return@mapNotNull null
            ParsedAsset(name, size, url)
        }

        val apkAsset = validAssets.firstOrNull {
            it.name.startsWith("omni-voice-android-spoke-", ignoreCase = true) &&
                it.name.endsWith(".apk", ignoreCase = true)
        } ?: validAssets.firstOrNull {
            it.name.equals("app-release.apk", ignoreCase = true)
        } ?: validAssets.firstOrNull {
            it.name.endsWith(".apk", ignoreCase = true)
        } ?: return null

        val sumsAsset = validAssets.firstOrNull {
            it.name.equals("SHA256SUMS.txt", ignoreCase = true) ||
                it.name.contains("sha256", ignoreCase = true)
        }

        val title = obj["name"]?.jsonPrimitive?.content.orEmpty().ifBlank { "OMNI-VOICE v$versionName" }
        val notes = sanitizeReleaseNotes(obj["body"]?.jsonPrimitive?.content.orEmpty())
        val pageUrl = obj["html_url"]?.jsonPrimitive?.content.orEmpty()
            .takeIf { isAllowedGithubUpdateUrl(it) }
            ?: "https://github.com/smukulsaini369090-hub/OMNI-VOICE/releases/latest"

        return AppReleaseInfo(
            tagName = tagName,
            versionName = versionName,
            title = title,
            releaseNotes = notes,
            releasePageUrl = pageUrl,
            apkAssetName = apkAsset.name,
            apkDownloadUrl = apkAsset.url,
            apkSizeBytes = apkAsset.size,
            checksumAssetUrl = sumsAsset?.url,
        )
    }

    fun extractExpectedSha256(sha256SumsText: String, targetFilename: String): String? {
        val targetLower = targetFilename.trim().lowercase()
        if (targetLower.isEmpty()) return null
        val hexRegex = Regex("^([a-fA-F0-9]{64})\\s+\\*?(.+)$")
        for (line in sha256SumsText.lineSequence()) {
            val match = hexRegex.matchEntire(line.trim()) ?: continue
            val digest = match.groupValues[1].lowercase()
            val name = match.groupValues[2].trim().substringAfterLast('/').lowercase()
            if (name == targetLower) {
                return digest
            }
        }
        return null
    }

    fun sanitizeReleaseNotes(rawBody: String): String {
        if (rawBody.isBlank()) {
            return "Performance, reliability, and security enhancements."
        }
        val cleaned = rawBody
            .replace(Regex("[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F]"), "")
            .replace(Regex("!?\\[([^\\]]+)]\\([^)]+\\)"), "$1")
            .replace(Regex("(?m)^#{1,6}\\s*"), "")
            .replace("**", "")
            .replace("`", "")
            .trim()
        return if (cleaned.length > 520) {
            cleaned.take(517).trimEnd() + "..."
        } else {
            cleaned
        }
    }

    fun isNewerRelease(
        candidateVersionName: String,
        installedVersionName: String = BuildConfig.VERSION_NAME,
        installedVersionCode: Int = BuildConfig.VERSION_CODE,
    ): Boolean {
        val cmp = compareSemVer(candidateVersionName, installedVersionName)
        if (cmp > 0) return true
        if (cmp < 0) return false
        return computeSemVerCode(candidateVersionName) > installedVersionCode
    }

    fun compareSemVer(candidate: String, current: String): Int {
        val a = parseSemVerTriplet(candidate)
        val b = parseSemVerTriplet(current)
        for (i in 0 until 3) {
            if (a[i] != b[i]) return a[i].compareTo(b[i])
        }
        return 0
    }

    fun computeSemVerCode(versionName: String): Int {
        val parts = parseSemVerTriplet(versionName)
        return (parts[0].coerceIn(0, 99) * 10_000) +
            (parts[1].coerceIn(0, 99) * 100) +
            parts[2].coerceIn(0, 99)
    }

    private fun parseSemVerTriplet(raw: String): IntArray {
        val core = raw.trim().trimStart('v', 'V').substringBefore('-').substringBefore('+')
        val nums = core.split('.').mapNotNull { it.trim().toIntOrNull() }
        return intArrayOf(
            nums.getOrElse(0) { 0 },
            nums.getOrElse(1) { 0 },
            nums.getOrElse(2) { 0 },
        )
    }
}
