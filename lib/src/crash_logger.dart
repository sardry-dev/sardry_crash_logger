// クラッシュ捕捉・クラッシュレポートの保存・ネイティブ層への設定同期。

import 'dart:async';
import 'dart:io';
import 'dart:ui' show ErrorCallback, PlatformDispatcher;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';

import 'crash_log_sanitizer.dart';
import 'path_utils.dart';
import 'recent_log_buffer.dart';

/// クラッシュログの保持件数上限の既定値。
const int maxCrashLogFiles = 20;

/// Dart とネイティブ層で設定を同期する MethodChannel 名。
const String crashLoggerChannelName = 'sardry_crash_logger';

const String _crashLogsDirName = 'crash_logs';
const String _enabledMarkerName = '.enabled';
const int _maxRecentLogLinesInReport = 200;

/// クラッシュログの発生源。
abstract final class CrashLogSource {
  static const flutter = 'flutter';
  static const platform = 'platform';
  static const zone = 'zone';
  static const android = 'android';
  static const linux = 'linux';
  static const windows = 'windows';
  static const manual = 'manual';
}

/// クラッシュロガーの設定。
@immutable
class CrashLoggerConfig {
  const CrashLoggerConfig({
    this.appName = 'Application',
    this.appInfo = '',
    this.maxFiles = maxCrashLogFiles,
    this.burstWindow = const Duration(seconds: 1),
    this.reportHeader = 'Crash Report',
  }) : assert(maxFiles > 0, 'maxFiles must be positive');

  /// アプリ名。ヘッダ・レポート・ネイティブ層へ反映する。
  final String appName;

  /// ビルド情報などアプリ固有の付加情報。
  final String appInfo;

  /// 保持するクラッシュログファイル数の上限。
  final int maxFiles;

  /// 同一シグネチャの連続発火を抑止する時間窓。
  final Duration burstWindow;

  /// レポート先頭に出力するヘッダ文字列。
  final String reportHeader;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is CrashLoggerConfig &&
          runtimeType == other.runtimeType &&
          appName == other.appName &&
          appInfo == other.appInfo &&
          maxFiles == other.maxFiles &&
          burstWindow == other.burstWindow &&
          reportHeader == other.reportHeader;

  @override
  int get hashCode =>
      Object.hash(appName, appInfo, maxFiles, burstWindow, reportHeader);
}

String _twoDigits(int v) => v.toString().padLeft(2, '0');
String _threeDigits(int v) => v.toString().padLeft(3, '0');

/// UTC の `YYYYMMDD` / `HHMMSS` / `mmm` を返す。
({String date, String time, String millis}) _utcFileStamp(DateTime now) {
  final utc = now.toUtc();
  return (
    date:
        '${utc.year.toString().padLeft(4, '0')}${_twoDigits(utc.month)}'
        '${_twoDigits(utc.day)}',
    time:
        '${_twoDigits(utc.hour)}${_twoDigits(utc.minute)}'
        '${_twoDigits(utc.second)}',
    millis: _threeDigits(utc.millisecond),
  );
}

String _normalizeSource(String source) {
  final letters = source.toLowerCase().replaceAll(RegExp(r'[^a-z]'), '');
  return letters.isEmpty ? CrashLogSource.manual : letters;
}

void _warn(String message) {
  if (kDebugMode) {
    debugPrint('sardry_crash_logger: $message');
  }
}

/// クラッシュ捕捉・クラッシュレポート保存を行うロガー。
class CrashLogger {
  CrashLogger({
    Future<Directory> Function()? supportDirectoryProvider,
    MethodChannel? channel,
    DateTime Function()? clock,
    RecentLogBuffer? recentLogBuffer,
  }) : _supportDirectoryProvider =
           supportDirectoryProvider ?? getApplicationSupportDirectory,
       _channel = channel ?? const MethodChannel(crashLoggerChannelName),
       _clock = clock ?? DateTime.now,
       _recentLogBuffer = recentLogBuffer ?? RecentLogBuffer.instance;

  /// アプリ全体で使うクラッシュロガー。
  static final CrashLogger instance = CrashLogger();

  final Future<Directory> Function() _supportDirectoryProvider;
  final MethodChannel _channel;
  final DateTime Function() _clock;
  final RecentLogBuffer _recentLogBuffer;

  CrashLoggerConfig _config = const CrashLoggerConfig();
  bool _enabled = false;
  bool _writing = false;
  int _enableGeneration = 0;
  Future<void> _enableQueue = Future<void>.value();
  Directory? _crashDirectory;
  String? _lastSignature;
  DateTime? _lastWriteAt;

  bool _handlersInstalled = false;
  FlutterExceptionHandler? _originalFlutterOnError;
  ErrorCallback? _originalPlatformOnError;

  bool get enabled => _enabled;

  /// クラッシュハンドラをインストールする。元のハンドラへは常に委譲する。
  void installHandlers({required CrashLoggerConfig config}) {
    _config = config;
    if (_handlersInstalled) return;
    _handlersInstalled = true;

    _originalFlutterOnError = FlutterError.onError;
    FlutterError.onError = (details) {
      handleFlutterError(details);
      _originalFlutterOnError?.call(details);
    };

    _originalPlatformOnError = PlatformDispatcher.instance.onError;
    PlatformDispatcher.instance.onError = (error, stack) {
      handlePlatformError(error, stack);
      return _originalPlatformOnError?.call(error, stack) ?? false;
    };
  }

  /// 保存先を確定し、有効／無効を反映する。
  Future<void> initialize({
    required CrashLoggerConfig config,
    required bool enabled,
  }) async {
    _config = config;
    await _resolveCrashDirectory();
    await setEnabled(enabled);
  }

  Future<Directory?> _resolveCrashDirectory() async {
    final cached = _crashDirectory;
    if (cached != null) return cached;
    try {
      final support = await _supportDirectoryProvider();
      final dir = Directory(joinPath(support.path, _crashLogsDirName));
      _crashDirectory = dir;
      return dir;
    } catch (_) {
      _warn('クラッシュログの保存先を取得できませんでした');
      return null;
    }
  }

  /// 有効／無効を切り替え、バッファ・マーカー・ネイティブ層へ即時反映する。
  Future<void> setEnabled(bool enabled) {
    final generation = ++_enableGeneration;
    _enabled = enabled;
    _recentLogBuffer.setEnabled(enabled);
    final result = _enableQueue.then((_) => _applyEnabled(enabled, generation));
    _enableQueue = result.catchError((Object _) {});
    return result;
  }

  Future<void> _applyEnabled(bool enabled, int generation) async {
    if (generation != _enableGeneration) return;
    final dir = await _resolveCrashDirectory();
    if (generation != _enableGeneration) return;
    if (dir != null) {
      try {
        final marker = File(joinPath(dir.path, _enabledMarkerName));
        if (enabled) {
          dir.createSync(recursive: true);
          if (!marker.existsSync()) {
            marker.writeAsStringSync('1', flush: true);
          }
        } else if (marker.existsSync()) {
          marker.deleteSync();
        }
      } catch (_) {
        _warn('クラッシュログの有効状態を保存できませんでした');
      }
    }
    if (generation != _enableGeneration) return;
    await _configureNative(enabled, dir);
  }

  Future<void> _configureNative(bool enabled, Directory? dir) async {
    final config = _config;
    final arguments = <String, Object>{
      'enabled': enabled,
      'directory': dir?.path ?? '',
      'appName': config.appName,
      'appInfo': config.appInfo,
      'maxFiles': config.maxFiles,
      'extraPatterns': CrashLogSanitizer.instance.customPatternSources,
    };
    try {
      await _channel.invokeMethod<void>('configure', arguments);
    } on MissingPluginException {
      _warn('クラッシュログのネイティブ連携が利用できません');
    } catch (_) {
      _warn('クラッシュログのネイティブ設定を同期できませんでした');
    }
  }

  String _buildMode() {
    if (kDebugMode) return 'debug';
    if (kProfileMode) return 'profile';
    if (kReleaseMode) return 'release';
    return 'unknown';
  }

  String _errorStringFor({
    required Object error,
    FlutterErrorDetails? details,
  }) {
    if (details != null) {
      try {
        return details.exceptionAsString();
      } catch (_) {
        return details.exception.toString();
      }
    }
    return error.toString();
  }

  String _firstStackLine(StackTrace? stack) {
    if (stack == null) return '';
    final text = stack.toString();
    final index = text.indexOf('\n');
    return (index == -1 ? text : text.substring(0, index)).trim();
  }

  String _buildReport({
    required CrashLoggerConfig config,
    required String source,
    required Object error,
    required StackTrace? stackTrace,
    required FlutterErrorDetails? details,
  }) {
    final now = _clock();
    final b = StringBuffer();
    b.writeln(config.reportHeader);
    b.writeln('Time (UTC): ${now.toUtc().toIso8601String()}');
    b.writeln('Time (Local): ${now.toIso8601String()}');
    b.writeln('Source: $source');
    b.writeln('App: ${config.appName}');
    b.writeln('AppInfo: ${config.appInfo}');
    b.writeln(
      'OS: ${Platform.operatingSystem} ${Platform.operatingSystemVersion}',
    );
    b.writeln('BuildMode: ${_buildMode()}');
    b.writeln('PID: $pid');
    b.writeln('Error:');
    if (details != null) {
      if (details.library != null) {
        b.writeln('  Library: ${details.library}');
      }
      if (details.context != null) {
        b.writeln('  Context: ${details.context}');
      }
      b.writeln('  ${_errorStringFor(error: error, details: details)}');
      final collector = details.informationCollector;
      if (collector != null) {
        try {
          for (final node in collector()) {
            b.writeln('  Info: $node');
          }
        } catch (_) {
          // 診断情報の収集に失敗してもレポートは書き出す。
        }
      }
    } else {
      b.writeln('  $error');
    }
    b.writeln('Stack Trace:');
    final stack = details?.stack ?? stackTrace;
    b.writeln(stack?.toString() ?? '(no stack trace)');
    final lines = _recentLogBuffer.lines;
    final tail = lines.length > _maxRecentLogLinesInReport
        ? lines.sublist(lines.length - _maxRecentLogLinesInReport)
        : lines;
    b.writeln('Recent Logs (${tail.length}):');
    for (final line in tail) {
      b.writeln(line);
    }
    return CrashLogSanitizer.instance.sanitize(b.toString());
  }

  /// 1 秒以内の完全同一シグネチャの連続発火だけを抑止する。
  bool _shouldSuppress({
    required String source,
    required String errorString,
    required StackTrace? stack,
    required DateTime now,
    required Duration burstWindow,
  }) {
    final signature =
        '$source\u0000$errorString\u0000${_firstStackLine(stack)}';
    final lastAt = _lastWriteAt;
    if (signature == _lastSignature &&
        lastAt != null &&
        now.difference(lastAt).abs() <= burstWindow) {
      return true;
    }
    return false;
  }

  void _writeCrashSync({
    required String source,
    required Object error,
    required StackTrace? stackTrace,
    FlutterErrorDetails? details,
  }) {
    if (!_enabled) return;
    if (_writing) return;
    _writing = true;
    try {
      final dir = _crashDirectory;
      if (dir == null) return;
      final config = _config;
      final normalizedSource = _normalizeSource(source);
      final now = _clock();
      final errorString = _errorStringFor(error: error, details: details);
      if (_shouldSuppress(
        source: normalizedSource,
        errorString: errorString,
        stack: details?.stack ?? stackTrace,
        now: now,
        burstWindow: config.burstWindow,
      )) {
        return;
      }

      final report = _buildReport(
        config: config,
        source: normalizedSource,
        error: error,
        stackTrace: stackTrace,
        details: details,
      );
      dir.createSync(recursive: true);
      try {
        final marker = File(joinPath(dir.path, _enabledMarkerName));
        if (!marker.existsSync()) marker.writeAsStringSync('1', flush: true);
      } catch (_) {
        _warn('クラッシュログの有効状態を保存できませんでした');
      }
      final stamp = _utcFileStamp(now);
      final baseName =
          'crash_${stamp.date}_${stamp.time}_${stamp.millis}_$normalizedSource';
      File? created;
      for (var seq = 0; seq < 1000; seq++) {
        final suffix = seq == 0 ? '' : '_$seq';
        final candidate = File(joinPath(dir.path, '$baseName$suffix.log'));
        try {
          candidate.createSync(exclusive: true);
          created = candidate;
          break;
        } on FileSystemException {
          if (FileSystemEntity.typeSync(candidate.path, followLinks: false) !=
              FileSystemEntityType.notFound) {
            continue;
          }
          rethrow;
        }
      }
      if (created == null) return;
      try {
        created.writeAsStringSync(report, flush: true);
      } catch (_) {
        try {
          created.deleteSync();
        } catch (_) {
          // 破損ファイルの削除に失敗しても元の例外を優先する。
        }
        rethrow;
      }
      _lastSignature =
          '$normalizedSource\u0000$errorString\u0000'
          '${_firstStackLine(details?.stack ?? stackTrace)}';
      _lastWriteAt = now;
      _rotate(dir, config.maxFiles);
    } catch (_) {
      _warn('クラッシュログを書き出せませんでした');
    } finally {
      _writing = false;
    }
  }

  static final _fileNamePattern = RegExp(
    r'^crash_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})_(\d{3})_([a-z]+)(?:_(\d+))?\.log$',
  );

  void _rotate(Directory dir, int maxFiles) {
    try {
      final limit = maxFiles < 1 ? 1 : maxFiles;
      final files = <({File file, DateTime timestamp, int seq, String name})>[];
      for (final entity in dir.listSync(followLinks: false)) {
        if (entity is! File) continue;
        final name = basenameOf(entity.path);
        final match = _fileNamePattern.firstMatch(name);
        if (match == null) continue;
        final timestamp = DateTime.utc(
          int.parse(match[1]!),
          int.parse(match[2]!),
          int.parse(match[3]!),
          int.parse(match[4]!),
          int.parse(match[5]!),
          int.parse(match[6]!),
          int.parse(match[7]!),
        );
        final seq = int.tryParse(match[9] ?? '') ?? 0;
        files.add((file: entity, timestamp: timestamp, seq: seq, name: name));
      }
      files.sort((a, b) {
        final byTime = a.timestamp.compareTo(b.timestamp);
        if (byTime != 0) return byTime;
        final bySeq = a.seq.compareTo(b.seq);
        return bySeq != 0 ? bySeq : a.name.compareTo(b.name);
      });
      while (files.length > limit) {
        final oldest = files.removeAt(0);
        try {
          oldest.file.deleteSync();
        } on FileSystemException {
          // 走査中に消えていた場合は無視する。
        }
      }
    } catch (_) {
      _warn('古いクラッシュログを削除できませんでした');
    }
  }

  /// 任意のエラーを 1 件クラッシュログとして記録する。
  void recordCrash(
    Object error, {
    StackTrace? stackTrace,
    String source = CrashLogSource.manual,
    FlutterErrorDetails? details,
  }) {
    _writeCrashSync(
      source: source,
      error: error,
      stackTrace: stackTrace,
      details: details,
    );
  }

  /// [FlutterError.onError] から呼ばれる。
  void handleFlutterError(FlutterErrorDetails details) {
    _writeCrashSync(
      source: CrashLogSource.flutter,
      error: details.exception,
      stackTrace: details.stack,
      details: details,
    );
  }

  /// [PlatformDispatcher.onError] から呼ばれる。
  void handlePlatformError(Object error, StackTrace stackTrace) {
    _writeCrashSync(
      source: CrashLogSource.platform,
      error: error,
      stackTrace: stackTrace,
    );
  }

  /// `runZonedGuarded` のエラーハンドラから呼ばれる。
  void handleZoneError(Object error, StackTrace stackTrace) {
    _writeCrashSync(
      source: CrashLogSource.zone,
      error: error,
      stackTrace: stackTrace,
    );
  }

  @visibleForTesting
  Future<void> initializeForTest({
    required Directory supportDirectory,
    required bool enabled,
    CrashLoggerConfig config = const CrashLoggerConfig(),
  }) {
    _config = config;
    _crashDirectory = Directory(
      joinPath(supportDirectory.path, _crashLogsDirName),
    );
    return setEnabled(enabled);
  }

  @visibleForTesting
  void resetForTest() {
    _enabled = false;
    _writing = false;
    _enableGeneration++;
    _enableQueue = Future<void>.value();
    _config = const CrashLoggerConfig();
    _recentLogBuffer.setEnabled(false);
    _crashDirectory = null;
    _lastSignature = null;
    _lastWriteAt = null;
    uninstallHandlersForTest();
  }

  @visibleForTesting
  void uninstallHandlersForTest() {
    if (!_handlersInstalled) return;
    FlutterError.onError = _originalFlutterOnError;
    PlatformDispatcher.instance.onError = _originalPlatformOnError;
    _originalFlutterOnError = null;
    _originalPlatformOnError = null;
    _handlersInstalled = false;
  }
}

/// main() 全体を `runZonedGuarded` で包む。
Future<void> runWithCrashLogging(Future<void> Function() body) async {
  final completer = Completer<void>();
  runZonedGuarded<void>(
    () {
      Future<void>.sync(body).then(
        (_) {
          if (!completer.isCompleted) completer.complete();
        },
        onError: (Object error, StackTrace stack) {
          CrashLogger.instance.handleZoneError(error, stack);
          if (!completer.isCompleted) completer.complete();
        },
      );
    },
    (error, stack) {
      CrashLogger.instance.handleZoneError(error, stack);
    },
  );
  await completer.future;
}
