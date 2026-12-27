package com.tomadoi.app.sardry_crash_logger

import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/** sardry_crash_logger の Android 側プラグイン。 */
class SardryCrashLoggerPlugin : FlutterPlugin, MethodChannel.MethodCallHandler {
    private var channel: MethodChannel? = null

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        CrashLogHandler.install(binding.applicationContext)
        val methodChannel = MethodChannel(binding.binaryMessenger, CHANNEL_NAME)
        methodChannel.setMethodCallHandler(this)
        channel = methodChannel
    }

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel?.setMethodCallHandler(null)
        channel = null
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        if (call.method != "configure") {
            result.notImplemented()
            return
        }
        val enabled = call.argument<Boolean>("enabled") ?: false
        val directory = call.argument<String>("directory")
        val appName = call.argument<String>("appName")
        val appInfo = call.argument<String>("appInfo")
        val maxFiles = (call.argument<Number>("maxFiles")?.toInt() ?: 20)
        val extraPatterns = call.argument<List<*>>("extraPatterns")
            ?.filterIsInstance<String>()
            ?: emptyList()
        CrashLogHandler.configure(
            enabled = enabled,
            directoryPath = directory,
            appName = appName,
            appInfo = appInfo,
            maxFiles = maxFiles,
            extraPatterns = extraPatterns,
        )
        result.success(null)
    }

    private companion object {
        const val CHANNEL_NAME = "sardry_crash_logger"
    }
}
