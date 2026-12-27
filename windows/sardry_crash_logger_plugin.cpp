#include "sardry_crash_logger_plugin.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <flutter/method_call.h>
#include <flutter/plugin_registrar_windows.h>
#include <flutter/standard_method_codec.h>
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>

#include "crash_handler.h"

namespace sardry_crash_logger {
namespace {

constexpr int kDefaultMaxCrashLogFiles = 20;
constexpr int kMaxAllowedCrashLogFiles = 1000;

const flutter::EncodableValue* LookupArgument(
    const flutter::EncodableMap& arguments,
    const char* key) {
  const auto it =
      arguments.find(flutter::EncodableValue(std::string(key)));
  if (it == arguments.end()) return nullptr;
  return &it->second;
}

bool ReadBoolArgument(const flutter::EncodableMap& arguments,
                      const char* key,
                      bool fallback) {
  const flutter::EncodableValue* value = LookupArgument(arguments, key);
  if (value == nullptr) return fallback;
  const bool* parsed = std::get_if<bool>(value);
  return parsed != nullptr ? *parsed : fallback;
}

std::wstring ReadStringArgument(const flutter::EncodableMap& arguments,
                                const char* key) {
  const flutter::EncodableValue* value = LookupArgument(arguments, key);
  if (value == nullptr) return std::wstring();
  const std::string* parsed = std::get_if<std::string>(value);
  if (parsed == nullptr || parsed->empty()) return std::wstring();
  const int size =
      MultiByteToWideChar(CP_UTF8, 0, parsed->data(),
                          static_cast<int>(parsed->size()), nullptr, 0);
  if (size <= 0) return std::wstring();
  std::wstring result(static_cast<size_t>(size), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, parsed->data(),
                      static_cast<int>(parsed->size()), result.data(), size);
  return result;
}

int ReadIntArgument(const flutter::EncodableMap& arguments,
                    const char* key,
                    int fallback) {
  const flutter::EncodableValue* value = LookupArgument(arguments, key);
  if (value == nullptr) return fallback;
  int64_t raw = 0;
  if (const int32_t* parsed32 = std::get_if<int32_t>(value)) {
    raw = *parsed32;
  } else if (const int64_t* parsed64 = std::get_if<int64_t>(value)) {
    raw = *parsed64;
  } else if (const double* parsed_double = std::get_if<double>(value)) {
    raw = static_cast<int64_t>(*parsed_double);
  } else {
    return fallback;
  }
  if (raw <= 0) return fallback;
  if (raw > kMaxAllowedCrashLogFiles) return kMaxAllowedCrashLogFiles;
  return static_cast<int>(raw);
}

}  // namespace

// static
void SardryCrashLoggerPlugin::RegisterWithRegistrar(
    flutter::PluginRegistrarWindows* registrar) {
  crash_handler_initialize();
  auto plugin = std::make_unique<SardryCrashLoggerPlugin>(registrar->messenger());
  registrar->AddPlugin(std::move(plugin));
}

SardryCrashLoggerPlugin::SardryCrashLoggerPlugin(
    flutter::BinaryMessenger* messenger) {
  channel_ = std::make_unique<
      flutter::MethodChannel<flutter::EncodableValue>>(
      messenger, "sardry_crash_logger",
      &flutter::StandardMethodCodec::GetInstance());
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<
                 flutter::MethodResult<flutter::EncodableValue>> result) {
        HandleMethodCall(call, std::move(result));
      });
}

SardryCrashLoggerPlugin::~SardryCrashLoggerPlugin() {
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
  }
  crash_handler_shutdown();
}

void SardryCrashLoggerPlugin::HandleMethodCall(
    const flutter::MethodCall<flutter::EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result) {
  if (call.method_name() != "configure") {
    result->NotImplemented();
    return;
  }
  const flutter::EncodableMap* arguments =
      std::get_if<flutter::EncodableMap>(call.arguments());
  flutter::EncodableMap empty_arguments;
  const flutter::EncodableMap& args =
      arguments != nullptr ? *arguments : empty_arguments;
  const bool enabled = ReadBoolArgument(args, "enabled", false);
  const std::wstring directory = ReadStringArgument(args, "directory");
  const std::wstring app_name = ReadStringArgument(args, "appName");
  const std::wstring app_info = ReadStringArgument(args, "appInfo");
  const int max_files =
      ReadIntArgument(args, "maxFiles", kDefaultMaxCrashLogFiles);
  crash_handler_configure(enabled, directory, app_name, app_info, max_files);
  result->Success();
}

}  // namespace sardry_crash_logger
