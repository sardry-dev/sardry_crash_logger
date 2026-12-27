#include "include/sardry_crash_logger/sardry_crash_logger_plugin_c_api.h"

#include <flutter/plugin_registrar_windows.h>

#include "sardry_crash_logger_plugin.h"

void SardryCrashLoggerPluginCApiRegisterWithRegistrar(
    FlutterDesktopPluginRegistrarRef registrar) {
  sardry_crash_logger::SardryCrashLoggerPlugin::RegisterWithRegistrar(
      flutter::PluginRegistrarManager::GetInstance()
          ->GetRegistrar<flutter::PluginRegistrarWindows>(registrar));
}
