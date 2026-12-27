#ifndef SARDRY_CRASH_LOGGER_CRASH_HANDLER_H_
#define SARDRY_CRASH_LOGGER_CRASH_HANDLER_H_

// クラッシュハンドラを初期化し、シグナルを捕捉できるようにする。
// 初期有効状態は保存先の .enabled マーカーで決まる。
void crash_handler_initialize();

// Dart 側の設定を反映する。
void crash_handler_configure(bool enabled,
                             const char* directory,
                             const char* app_name,
                             const char* app_info,
                             int max_files);

#endif  // SARDRY_CRASH_LOGGER_CRASH_HANDLER_H_
