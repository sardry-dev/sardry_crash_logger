// クラッシュレポートに添える直近ログのリングバッファ。

import 'crash_log_sanitizer.dart';

/// クラッシュレポートに添える直近のログを保持するリングバッファ。
class RecentLogBuffer {
  RecentLogBuffer({this.maxLines = 200, this.maxLineLength = 2000})
    : assert(maxLines > 0, 'maxLines must be positive'),
      assert(maxLineLength > 0, 'maxLineLength must be positive');

  /// アプリ全体で共有するリングバッファ。
  static final RecentLogBuffer instance = RecentLogBuffer();

  /// 保持する最大行数。
  final int maxLines;

  /// 1 行あたりの最大文字数。超過分は切り詰める。
  final int maxLineLength;

  final List<String> _lines = [];
  bool _enabled = false;

  bool get enabled => _enabled;

  /// 有効／無効を切り替える。無効にすると保持中の行も消す。
  void setEnabled(bool enabled) {
    _enabled = enabled;
    if (!enabled) _lines.clear();
  }

  /// 1 行追加する。投入時にサニタイズし、長さをクランプする。
  void add(String line) {
    if (!_enabled) return;
    final sanitized = CrashLogSanitizer.instance.sanitize(line);
    final clamped = sanitized.length <= maxLineLength
        ? sanitized
        : '${sanitized.substring(0, maxLineLength - 1)}…';
    _lines.add(clamped);
    while (_lines.length > maxLines) {
      _lines.removeAt(0);
    }
  }

  /// 保持中の行（古い順）のスナップショット。
  List<String> get lines => List<String>.unmodifiable(_lines);

  /// 保持中の行（古い順）のスナップショット。
  List<String> snapshot() => lines;

  /// 保持中の行を消す。
  void clear() => _lines.clear();
}
