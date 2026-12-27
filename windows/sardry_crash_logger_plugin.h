#ifndef FLUTTER_PLUGIN_SARDRY_CRASH_LOGGER_PLUGIN_H_
#define FLUTTER_PLUGIN_SARDRY_CRASH_LOGGER_PLUGIN_H_

#include <flutter/method_channel.h>
#include <flutter/plugin_registrar_windows.h>
#include <flutter/standard_method_codec.h>

#include <memory>

namespace sardry_crash_logger {

class SardryCrashLoggerPlugin : public flutter::Plugin {
 public:
  static void RegisterWithRegistrar(
      flutter::PluginRegistrarWindows* registrar);

  explicit SardryCrashLoggerPlugin(flutter::BinaryMessenger* messenger);

  ~SardryCrashLoggerPlugin() override;

  // Disallow copy and assign.
  SardryCrashLoggerPlugin(const SardryCrashLoggerPlugin&) = delete;
  SardryCrashLoggerPlugin& operator=(const SardryCrashLoggerPlugin&) = delete;

 private:
  void HandleMethodCall(
      const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);

  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

}  // namespace sardry_crash_logger

#endif  // FLUTTER_PLUGIN_SARDRY_CRASH_LOGGER_PLUGIN_H_
