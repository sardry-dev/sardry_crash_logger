#include "include/sardry_crash_logger/sardry_crash_logger_plugin.h"

#include <flutter_linux/flutter_linux.h>
#include <gtk/gtk.h>

#include <algorithm>
#include <cstring>

#include "crash_handler.h"

#define SARDRY_CRASH_LOGGER_PLUGIN(obj)                              \
  (G_TYPE_CHECK_INSTANCE_CAST((obj),                                 \
                              sardry_crash_logger_plugin_get_type(), \
                              SardryCrashLoggerPlugin))

struct _SardryCrashLoggerPlugin {
  GObject parent_instance;
};

G_DEFINE_TYPE(SardryCrashLoggerPlugin,
              sardry_crash_logger_plugin,
              g_object_get_type())

namespace {

constexpr int kDefaultMaxCrashLogFiles = 20;
constexpr int kMaxAllowedCrashLogFiles = 1000;

int ReadIntArgument(FlValue* args, const char* key, int fallback) {
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) {
    return fallback;
  }
  FlValue* value = fl_value_lookup_string(args, key);
  if (value == nullptr || fl_value_get_type(value) != FL_VALUE_TYPE_INT) {
    return fallback;
  }
  const int64_t raw = fl_value_get_int(value);
  if (raw <= 0) return fallback;
  if (raw > kMaxAllowedCrashLogFiles) return kMaxAllowedCrashLogFiles;
  return static_cast<int>(raw);
}

const char* ReadStringArgument(FlValue* args, const char* key) {
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) {
    return nullptr;
  }
  FlValue* value = fl_value_lookup_string(args, key);
  if (value == nullptr || fl_value_get_type(value) != FL_VALUE_TYPE_STRING) {
    return nullptr;
  }
  return fl_value_get_string(value);
}

bool ReadBoolArgument(FlValue* args, const char* key, bool fallback) {
  if (args == nullptr || fl_value_get_type(args) != FL_VALUE_TYPE_MAP) {
    return fallback;
  }
  FlValue* value = fl_value_lookup_string(args, key);
  if (value == nullptr || fl_value_get_type(value) != FL_VALUE_TYPE_BOOL) {
    return fallback;
  }
  return fl_value_get_bool(value);
}

void HandleMethodCall(SardryCrashLoggerPlugin* self,
                      FlMethodCall* method_call) {
  (void)self;
  const gchar* method = fl_method_call_get_name(method_call);
  if (g_strcmp0(method, "configure") == 0) {
    FlValue* args = fl_method_call_get_args(method_call);
    const bool enabled = ReadBoolArgument(args, "enabled", false);
    const char* directory = ReadStringArgument(args, "directory");
    const char* app_name = ReadStringArgument(args, "appName");
    const char* app_info = ReadStringArgument(args, "appInfo");
    const int max_files = ReadIntArgument(
        args, "maxFiles", kDefaultMaxCrashLogFiles);
    crash_handler_configure(enabled, directory, app_name, app_info, max_files);
    fl_method_call_respond_success(method_call, nullptr, nullptr);
    return;
  }
  fl_method_call_respond_not_implemented(method_call, nullptr);
}

void MethodCallCallback(FlMethodChannel* channel,
                        FlMethodCall* method_call,
                        gpointer user_data) {
  (void)channel;
  HandleMethodCall(SARDRY_CRASH_LOGGER_PLUGIN(user_data), method_call);
}

}  // namespace

static void sardry_crash_logger_plugin_dispose(GObject* object) {
  G_OBJECT_CLASS(sardry_crash_logger_plugin_parent_class)->dispose(object);
}

static void sardry_crash_logger_plugin_class_init(
    SardryCrashLoggerPluginClass* klass) {
  G_OBJECT_CLASS(klass)->dispose = sardry_crash_logger_plugin_dispose;
}

static void sardry_crash_logger_plugin_init(SardryCrashLoggerPlugin* self) {
  (void)self;
}

void sardry_crash_logger_plugin_register_with_registrar(
    FlPluginRegistrar* registrar) {
  crash_handler_initialize();

  SardryCrashLoggerPlugin* plugin = SARDRY_CRASH_LOGGER_PLUGIN(
      g_object_new(sardry_crash_logger_plugin_get_type(), nullptr));

  g_autoptr(FlStandardMethodCodec) codec = fl_standard_method_codec_new();
  g_autoptr(FlMethodChannel) channel = fl_method_channel_new(
      fl_plugin_registrar_get_messenger(registrar),
      "sardry_crash_logger",
      FL_METHOD_CODEC(codec));
  fl_method_channel_set_method_call_handler(
      channel, MethodCallCallback, g_object_ref(plugin), g_object_unref);

  g_object_unref(plugin);
}
