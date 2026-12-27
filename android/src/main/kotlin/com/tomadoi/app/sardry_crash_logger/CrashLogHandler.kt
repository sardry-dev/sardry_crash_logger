package com.tomadoi.app.sardry_crash_logger

import android.content.Context
import android.os.Build
import android.os.Process
import android.util.Log
import java.io.File
import java.io.FileOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.nio.file.Files
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.atomic.AtomicBoolean

private const val CRASH_LOG_TAG = "SardryCrashLog"
private const val DEFAULT_MAX_CRASH_LOG_FILES = 20
private const val MAX_EXTRA_PATTERNS = 64
private const val MAX_EXTRA_PATTERN_LENGTH = 4096
private const val REDACTED = "[REDACTED]"
private const val SECRET_KEY_PATTERN =
    "access_?token|refresh_?token|id_?token|login_?token|auth_?token|" +
        "session_?token|client_?secret|api_?token|api_?key|secret_?key|" +
        "access_?key|signing_?key|recovery_?key|private_?key|code_?verifier|" +
        "session_?key|key_?material|passphrase|passcode|passwd|password|" +
        "authorization|set-cookie|cookie|" +
        "x[-_](?:[a-z0-9]+[-_])*(?:token|key|secret)|" +
        "secret|jwt|token"

private val urlCredentialsRegex = Regex(
    """(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@]+):([^/\s@]+)@""",
)
private val urlTokenUserinfoRegex = Regex(
    """(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]*://)([^/\s@:]+)@""",
)
private val authHeaderRegex = Regex(
    """\b(Proxy-Authorization|Authorization)[ \t]*:[ \t]*(?:(?!(?:"|'))(?:(Bearer|Basic)[ \t]+(?:\[REDACTED\]|[^\r\n,;"'}\]]+))|(?!(?:"|'))(?!(?:Bearer|Basic)\b)(?:[A-Za-z][A-Za-z0-9_-]*[ \t]+)?(\[REDACTED\]|[^\r\n}\]]+))""",
    RegexOption.IGNORE_CASE,
)
private val cookieHeaderRegex = Regex(
    """\b(Set-Cookie|Cookie)[ \t]*:[ \t]*[^\r\n]+""",
    RegexOption.IGNORE_CASE,
)
private val secretHeaderRegex = Regex(
    """(?<![A-Za-z0-9_-])(X-(?:[A-Za-z0-9]+-)*(?:Token|Key|Secret))[ \t]*:[ \t]*(\[REDACTED\]|[^\r\n}\]]+)""",
    RegexOption.IGNORE_CASE,
)
private val queryParamRegex = Regex(
    """([?&#](?:access_?token|refresh_?token|id_?token|login_?token|loginToken|auth_?token|session_?token|client_?secret|recovery_?key|private_?key|code_?verifier|session_?key|key_?material|passphrase|passcode|passwd|password|secret_?key|api_?key|api_?token|access_?key|signing_?key|secret|jwt|token|code)=)([^&\s#]+)""",
    RegexOption.IGNORE_CASE,
)
private val jwtRegex = Regex(
    """(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}""",
)
private val bearerStandaloneRegex = Regex(
    """Bearer[ \t]+(?:\[REDACTED\]|[^\s,;"'}\]]+)""",
    RegexOption.IGNORE_CASE,
)
private val jsonDoubleQuotedRegex = Regex(
    "\"($SECRET_KEY_PATTERN)\"(\\s*[:=]\\s*)\"(?:\\\\.|[^\"\\\\])*\"",
    RegexOption.IGNORE_CASE,
)
private val jsonSingleQuotedRegex = Regex(
    """'($SECRET_KEY_PATTERN)'(\s*[:=]\s*)'(?:\\.|[^'\\])*'""",
    RegexOption.IGNORE_CASE,
)
private val quotedKeyUnquotedValueRegex = Regex(
    """(["'])($SECRET_KEY_PATTERN)\1(\s*[:=]\s*)(?!(?:["']))(\[REDACTED\]|\[[^\[\]]*\]|\{[^{}]*\}|[^,\s}\]]+)""",
    RegexOption.IGNORE_CASE,
)
private val unquotedSecretPairRegex = Regex(
    """(?<![A-Za-z0-9_-])($SECRET_KEY_PATTERN)(?![A-Za-z0-9_-])(\s*[:=]\s*)(?!(?:(?:Bearer|Basic)\s+\[REDACTED\]))(\[REDACTED\]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\[[^\[\]]*\]|\{[^{}]*\}|[^\s,;}\]]+)""",
    RegexOption.IGNORE_CASE,
)
private val crashLogFileNameRegex = Regex(
    """^crash_(\d{8})_(\d{6})_(\d{3})_([a-z]+)(?:_(\d+))?\.log$""",
)

private const val PEM_BEGIN_PREFIX = "-----BEGIN "
private const val PEM_END_PREFIX = "-----END "
private const val PEM_PRIVATE_KEY_SUFFIX = "PRIVATE KEY"
private const val PEM_MARKER_SUFFIX = "-----"

private data class PemMarker(val start: Int, val end: Int)

private fun asciiEqualsIgnoreCase(text: String, offset: Int, expected: String): Boolean {
    if (offset < 0 || offset + expected.length > text.length) return false
    for (i in expected.indices) {
        val actual = text[offset + i]
        val wanted = expected[i]
        if (actual == wanted) continue
        val actualLower = if (actual in 'A'..'Z') (actual.code + 32).toChar() else actual
        val wantedLower = if (wanted in 'A'..'Z') (wanted.code + 32).toChar() else wanted
        if (actualLower != wantedLower) return false
    }
    return true
}

private fun isPemLabelChar(c: Char): Boolean =
    c == ' ' || c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9'

private fun findPemMarkerEnd(text: String, start: Int, prefix: String): Int {
    if (!asciiEqualsIgnoreCase(text, start, prefix)) return -1
    val labelStart = start + prefix.length
    var pos = labelStart
    while (pos < text.length && isPemLabelChar(text[pos])) ++pos
    val suffixStart = pos - PEM_PRIVATE_KEY_SUFFIX.length
    if (suffixStart < labelStart) return -1
    if (!asciiEqualsIgnoreCase(text, suffixStart, PEM_PRIVATE_KEY_SUFFIX)) return -1
    if (!asciiEqualsIgnoreCase(text, pos, PEM_MARKER_SUFFIX)) return -1
    return pos + PEM_MARKER_SUFFIX.length
}

/** 秘密鍵 PEM ブロック（途中で切れたものを含む）を線形走査でマスクする。 */
private fun redactPemPrivateKeys(input: String): String {
    val begins = ArrayList<PemMarker>()
    val ends = ArrayList<PemMarker>()
    var index = 0
    while (index < input.length) {
        val beginEnd = findPemMarkerEnd(input, index, PEM_BEGIN_PREFIX)
        if (beginEnd >= 0) {
            begins.add(PemMarker(index, beginEnd))
            index = beginEnd
            continue
        }
        val endEnd = findPemMarkerEnd(input, index, PEM_END_PREFIX)
        if (endEnd >= 0) {
            ends.add(PemMarker(index, endEnd))
            index = endEnd
            continue
        }
        index++
    }
    if (begins.isEmpty()) return input
    val builder = StringBuilder(input.length)
    var cursor = 0
    var endCursor = 0
    for (begin in begins) {
        if (begin.start < cursor) continue
        while (endCursor < ends.size && ends[endCursor].start < begin.end) {
            endCursor++
        }
        builder.append(input.substring(cursor, begin.start))
        builder.append(REDACTED)
        if (endCursor < ends.size) {
            cursor = ends[endCursor].end
            endCursor++
        } else {
            cursor = input.length
            break
        }
    }
    if (cursor == 0) return input
    builder.append(input.substring(cursor))
    return builder.toString()
}

/** トークン・JWT・認証ヘッダ・Cookie・パスワード・PEM 秘密鍵をマスクする。 */
internal fun sanitizeCrashLogText(
    text: String,
    extraPatterns: List<Regex> = emptyList(),
): String {
    if (text.isEmpty()) return text
    var out = redactPemPrivateKeys(text)
    // 汎用ルールは key=value 等の先頭トークンだけを部分マスクし得るため、
    // 追加パターンを汎用ルールより先に適用して全体を伏せる。
    for (regex in extraPatterns) {
        try {
            out = regex.replace(out, REDACTED)
        } catch (_: Throwable) {
            // 追加パターンの適用失敗でクラッシュ書き出しを止めない。
        }
    }
    out = urlCredentialsRegex.replace(out) { m ->
        "${m.groupValues[1]}$REDACTED@"
    }
    out = urlTokenUserinfoRegex.replace(out) { m ->
        "${m.groupValues[1]}$REDACTED@"
    }
    out = authHeaderRegex.replace(out) { m ->
        val name = m.groupValues[1]
        val bearerOrBasic = m.groupValues[2]
        if (bearerOrBasic.isNotEmpty()) {
            "$name: $bearerOrBasic $REDACTED"
        } else {
            "$name: $REDACTED"
        }
    }
    out = cookieHeaderRegex.replace(out) { m -> "${m.groupValues[1]}: $REDACTED" }
    out = secretHeaderRegex.replace(out) { m -> "${m.groupValues[1]}: $REDACTED" }
    out = queryParamRegex.replace(out) { m -> "${m.groupValues[1]}$REDACTED" }
    out = jwtRegex.replace(out, REDACTED)
    out = bearerStandaloneRegex.replace(out, "Bearer $REDACTED")
    out = jsonDoubleQuotedRegex.replace(out) { m ->
        "\"${m.groupValues[1]}\"${m.groupValues[2]}\"$REDACTED\""
    }
    out = jsonSingleQuotedRegex.replace(out) { m ->
        "'${m.groupValues[1]}'${m.groupValues[2]}'$REDACTED'"
    }
    out = quotedKeyUnquotedValueRegex.replace(out) { m ->
        val value = m.groupValues[4]
        if (value == REDACTED) {
            m.value
        } else {
            val quote = m.groupValues[1]
            "$quote${m.groupValues[2]}$quote${m.groupValues[3]}$REDACTED"
        }
    }
    out = unquotedSecretPairRegex.replace(out) { m ->
        val value = m.groupValues[3]
        if (value == REDACTED) {
            m.value
        } else if (value.length >= 2 &&
            ((value.startsWith("\"") && value.endsWith("\"")) ||
                (value.startsWith("'") && value.endsWith("'")))
        ) {
            val quote = value.substring(0, 1)
            "${m.groupValues[1]}${m.groupValues[2]}$quote$REDACTED$quote"
        } else {
            "${m.groupValues[1]}${m.groupValues[2]}$REDACTED"
        }
    }
    return out
}

object CrashLogHandler : Thread.UncaughtExceptionHandler {
    private val lock = Any()
    private val enabled = AtomicBoolean(false)
    private val writing = AtomicBoolean(false)

    @Volatile
    private var directory: File? = null

    @Volatile
    private var appName: String = ""

    @Volatile
    private var appInfo: String = ""

    @Volatile
    private var maxFiles: Int = DEFAULT_MAX_CRASH_LOG_FILES

    @Volatile
    private var extraPatterns: List<Regex> = emptyList()

    @Volatile
    private var originalHandler: Thread.UncaughtExceptionHandler? = null

    @Volatile
    private var installed = false

    fun install(context: Context) {
        synchronized(lock) {
            if (installed) return
            installed = true
            val dir = File(context.filesDir, "crash_logs")
            directory = dir
            if (appName.isEmpty()) {
                appName = try {
                    val info = context.applicationInfo
                    context.packageManager.getApplicationLabel(info).toString()
                } catch (_: Exception) {
                    ""
                }
            }
            enabled.set(File(dir, ".enabled").exists())
            originalHandler = Thread.getDefaultUncaughtExceptionHandler()
            Thread.setDefaultUncaughtExceptionHandler(this)
        }
    }

    fun configure(
        enabled: Boolean,
        directoryPath: String?,
        appName: String?,
        appInfo: String?,
        maxFiles: Int,
        extraPatterns: List<String>?,
    ) {
        synchronized(lock) {
            val resolvedDirectory =
                if (!directoryPath.isNullOrBlank()) File(directoryPath) else directory
            if (resolvedDirectory != null) directory = resolvedDirectory
            if (!appName.isNullOrEmpty()) this.appName = appName
            if (appInfo != null) this.appInfo = appInfo
            if (maxFiles > 0) this.maxFiles = maxFiles.coerceIn(1, 1000)
            if (extraPatterns != null) {
                this.extraPatterns = compileExtraPatterns(extraPatterns)
            }
            this.enabled.set(enabled)
            val dir = resolvedDirectory
            if (dir != null) {
                val marker = File(dir, ".enabled")
                try {
                    if (enabled) {
                        dir.mkdirs()
                        if (!marker.exists()) marker.writeText("1")
                    } else if (marker.exists()) {
                        marker.delete()
                    }
                } catch (e: Exception) {
                    Log.w(CRASH_LOG_TAG, "failed to update marker", e)
                }
            }
        }
    }

    private fun compileExtraPatterns(patterns: List<String>): List<Regex> {
        if (patterns.isEmpty()) return emptyList()
        val compiled = ArrayList<Regex>(minOf(patterns.size, MAX_EXTRA_PATTERNS))
        for (raw in patterns.take(MAX_EXTRA_PATTERNS)) {
            if (raw.isEmpty() || raw.length > MAX_EXTRA_PATTERN_LENGTH) continue
            try {
                compiled.add(Regex(raw))
            } catch (_: Throwable) {
                // 不正な正規表現は無視して残りのパターンを適用する。
            }
        }
        return compiled
    }

    override fun uncaughtException(thread: Thread, throwable: Throwable) {
        if (enabled.get() && writing.compareAndSet(false, true)) {
            try {
                writeReport(thread, throwable)
            } catch (t: Throwable) {
                try {
                    Log.w(CRASH_LOG_TAG, "failed to write crash log", t)
                } catch (_: Throwable) {
                }
            } finally {
                writing.set(false)
            }
        }
        val original = originalHandler
        if (original != null && original !== this) {
            original.uncaughtException(thread, throwable)
        }
    }

    private fun buildReport(
        thread: Thread,
        throwable: Throwable,
        now: Date,
        appName: String,
        appInfo: String,
    ): String {
        val utc = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(now)
        val local = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", Locale.US).format(now)
        val writer = StringWriter()
        throwable.printStackTrace(PrintWriter(writer))
        return buildString {
            appendLine("$appName Crash Report (Android native)")
            appendLine("Time (UTC): $utc")
            appendLine("Time (Local): $local")
            appendLine("Source: android")
            appendLine("App: $appName")
            appendLine("AppInfo: $appInfo")
            appendLine(
                "OS: Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT}) " +
                    "${Build.MANUFACTURER} ${Build.MODEL}",
            )
            appendLine("PID: ${Process.myPid()}")
            appendLine("Thread: ${thread.name}")
            appendLine("Error:")
            appendLine(writer.toString())
        }
    }

    private fun writeReport(thread: Thread, throwable: Throwable) {
        val dir = directory ?: return
        val currentAppName = appName.ifEmpty { "Application" }
        val currentAppInfo = appInfo
        val currentMaxFiles = maxFiles
        val currentPatterns = extraPatterns
        try {
            if (!dir.exists()) dir.mkdirs()
        } catch (e: Exception) {
            Log.w(CRASH_LOG_TAG, "failed to create crash log directory", e)
        }
        try {
            val marker = File(dir, ".enabled")
            if (!marker.exists()) marker.writeText("1")
        } catch (e: Exception) {
            Log.w(CRASH_LOG_TAG, "failed to write crash log marker", e)
        }

        val now = Date()
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss_SSS", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(now)
        val baseName = "crash_${stamp}_android"
        var target: File? = null
        for (seq in 0 until 1000) {
            val suffix = if (seq == 0) "" else "_$seq"
            val candidate = File(dir, "$baseName$suffix.log")
            if (candidate.createNewFile()) {
                target = candidate
                break
            }
        }
        val file = target ?: return
        try {
            val report = sanitizeCrashLogText(
                buildReport(thread, throwable, now, currentAppName, currentAppInfo),
                currentPatterns,
            )
            FileOutputStream(file).use { out ->
                out.write(report.toByteArray(Charsets.UTF_8))
                out.flush()
                try {
                    out.fd.sync()
                } catch (_: Exception) {
                }
            }
        } catch (t: Throwable) {
            try {
                file.delete()
            } catch (_: Throwable) {
            }
            throw t
        }
        rotate(dir, currentMaxFiles)
    }

    private data class CrashLogFile(
        val file: File,
        val timestamp: Long,
        val sequence: Long,
    )

    private fun parseCrashLogFile(file: File): CrashLogFile? {
        val match = crashLogFileNameRegex.matchEntire(file.name) ?: return null
        val timestamp =
            (match.groupValues[1] + match.groupValues[2] + match.groupValues[3])
                .toLongOrNull() ?: return null
        val sequenceText = match.groupValues[5]
        val sequence =
            if (sequenceText.isEmpty()) 0L
            else sequenceText.toLongOrNull() ?: return null
        return CrashLogFile(file, timestamp, sequence)
    }

    private fun rotate(dir: File, maxFiles: Int) {
        val limit = maxFiles.coerceAtLeast(1)
        try {
            val files = (dir.listFiles() ?: return)
                .mapNotNull { file ->
                    if (!file.isFile) return@mapNotNull null
                    if (Files.isSymbolicLink(file.toPath())) return@mapNotNull null
                    parseCrashLogFile(file)
                }
                .sortedWith(
                    compareBy<CrashLogFile>(
                        { it.timestamp },
                        { it.sequence },
                        { it.file.name },
                    ),
                )
            var excess = files.size - limit
            for (entry in files) {
                if (excess <= 0) break
                if (entry.file.delete()) excess--
            }
        } catch (e: Exception) {
            Log.w(CRASH_LOG_TAG, "failed to rotate crash logs", e)
        }
    }
}
