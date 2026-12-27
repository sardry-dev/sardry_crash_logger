// 保存済みクラッシュログの一覧・閲覧・削除。

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data' show BytesBuilder;

import 'package:meta/meta.dart';
import 'package:path_provider/path_provider.dart';

import 'crash_log_sanitizer.dart';
import 'path_utils.dart';

/// 読み込むクラッシュログのサイズ上限（2 MiB）。
const int maxCrashLogReadBytes = 2 * 1024 * 1024;

const String _crashLogsDirName = 'crash_logs';

final _fileNamePattern = RegExp(
  r'^crash_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})_(\d{3})_([a-z]+)(?:_(\d+))?\.log$',
);

/// 保存済みクラッシュログのメタデータ。
@immutable
class CrashLogEntry {
  const CrashLogEntry({
    required this.path,
    required this.fileName,
    required this.source,
    required this.timestamp,
    required this.sizeBytes,
  });

  final String path;
  final String fileName;
  final String source;
  final DateTime timestamp;
  final int sizeBytes;

  @override
  bool operator ==(Object other) =>
      identical(this, other) ||
      other is CrashLogEntry &&
          runtimeType == other.runtimeType &&
          path == other.path &&
          fileName == other.fileName &&
          source == other.source &&
          timestamp == other.timestamp &&
          sizeBytes == other.sizeBytes;

  @override
  int get hashCode => Object.hash(path, fileName, source, timestamp, sizeBytes);

  @override
  String toString() =>
      'CrashLogEntry(path: $path, fileName: $fileName, source: $source, '
      'timestamp: $timestamp, sizeBytes: $sizeBytes)';
}

/// 保存済みクラッシュログの一覧・閲覧・削除を行うストア。
///
/// ファイル保存ダイアログやフォルダオープンは含まない。必要ならアプリ側で
/// [resolveDirectory] と [readLog] を使って自由に実装する。
class CrashLogStore {
  CrashLogStore({Future<Directory> Function()? supportDirectoryProvider})
    : _supportDirectoryProvider =
          supportDirectoryProvider ?? getApplicationSupportDirectory;

  final Future<Directory> Function() _supportDirectoryProvider;

  static bool _isCrashLogName(String name) => _fileNamePattern.hasMatch(name);

  static ({DateTime timestamp, String source, int seq}) _parseFileName(
    String name,
    DateTime fallback,
  ) {
    final match = _fileNamePattern.firstMatch(name);
    if (match == null) {
      return (timestamp: fallback, source: 'unknown', seq: 0);
    }
    final timestamp = DateTime.utc(
      int.parse(match[1]!),
      int.parse(match[2]!),
      int.parse(match[3]!),
      int.parse(match[4]!),
      int.parse(match[5]!),
      int.parse(match[6]!),
      int.parse(match[7]!),
    );
    return (
      timestamp: timestamp,
      source: match[8]!,
      seq: int.tryParse(match[9] ?? '') ?? 0,
    );
  }

  /// クラッシュログの保存ディレクトリを解決する（作成はしない）。
  Future<Directory> resolveDirectory() async {
    final support = await _supportDirectoryProvider();
    return Directory(joinPath(support.path, _crashLogsDirName));
  }

  /// 保存済みログを新しい順に返す。`crash_*.log` のみ対象。
  Future<List<CrashLogEntry>> listLogs() async {
    final dir = await resolveDirectory();
    if (!dir.existsSync()) return const [];
    final entries = <({CrashLogEntry entry, int seq})>[];
    for (final entity in dir.listSync(followLinks: false)) {
      if (entity is! File) continue;
      final name = basenameOf(entity.path);
      if (!_isCrashLogName(name)) continue;
      try {
        final stat = entity.statSync();
        final parsed = _parseFileName(name, stat.modified);
        entries.add((
          entry: CrashLogEntry(
            path: entity.path,
            fileName: name,
            source: parsed.source,
            timestamp: parsed.timestamp,
            sizeBytes: stat.size,
          ),
          seq: parsed.seq,
        ));
      } on FileSystemException {
        // 走査中に消えたファイルは無視する。
      }
    }
    entries.sort((a, b) {
      final byTime = b.entry.timestamp.compareTo(a.entry.timestamp);
      if (byTime != 0) return byTime;
      final bySeq = b.seq.compareTo(a.seq);
      if (bySeq != 0) return bySeq;
      return b.entry.fileName.compareTo(a.entry.fileName);
    });
    return entries.map((e) => e.entry).toList();
  }

  /// ログ本文を読み込む。2 MiB を超える場合は拒否し、最終サニタイズを適用する。
  ///
  /// 読み込みは上限 + 1 バイトに制限して [RandomAccessFile.readSync] で行い、
  /// 巨大ファイルでも全量をメモリへ展開しない。
  Future<String> readLog(CrashLogEntry entry) async {
    final name = basenameOf(entry.path);
    if (!_isCrashLogName(name)) {
      throw FileSystemException('クラッシュログ名ではありません', entry.path);
    }
    final dir = await resolveDirectory();
    final path = joinPath(dir.path, name);
    final type = FileSystemEntity.typeSync(path, followLinks: false);
    if (type != FileSystemEntityType.file) {
      throw FileSystemException('クラッシュログが見つかりません', path);
    }
    final file = File(path);
    RandomAccessFile? raf;
    try {
      raf = file.openSync(mode: FileMode.read);
      final limit = maxCrashLogReadBytes + 1;
      final builder = BytesBuilder(copy: false);
      while (builder.length < limit) {
        final chunk = raf.readSync(limit - builder.length);
        if (chunk.isEmpty) break;
        builder.add(chunk);
      }
      final bytes = builder.takeBytes();
      if (bytes.length > maxCrashLogReadBytes) {
        throw FileSystemException(
          'クラッシュログが大きすぎます（${bytes.length} bytes）',
          path,
        );
      }
      final text = utf8.decode(bytes, allowMalformed: true);
      return CrashLogSanitizer.instance.sanitize(text);
    } finally {
      raf?.closeSync();
    }
  }

  /// 1 件削除する。`crash_*.log` 以外とシンボリックリンクは削除しない。
  Future<void> deleteLog(CrashLogEntry entry) async {
    final name = basenameOf(entry.path);
    if (!_isCrashLogName(name)) return;
    final dir = await resolveDirectory();
    final path = joinPath(dir.path, name);
    final type = FileSystemEntity.typeSync(path, followLinks: false);
    if (type != FileSystemEntityType.file) return;
    try {
      File(path).deleteSync();
    } on FileSystemException {
      if (FileSystemEntity.typeSync(path, followLinks: false) ==
          FileSystemEntityType.notFound) {
        return;
      }
      rethrow;
    }
  }

  /// `crash_*.log` のみすべて削除する。`.enabled` マーカーやその他のファイルは残す。
  Future<void> deleteAllLogs() async {
    final dir = await resolveDirectory();
    if (!dir.existsSync()) return;
    for (final entity in dir.listSync(followLinks: false)) {
      if (entity is! File) continue;
      final name = basenameOf(entity.path);
      if (!_isCrashLogName(name)) continue;
      try {
        entity.deleteSync();
      } on FileSystemException {
        // 走査中に消えていた場合は無視する。
      }
    }
  }
}
