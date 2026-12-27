// パッケージ内のパス操作（`path` パッケージに依存しないための最小実装）。

import 'dart:io';

/// [base] の末尾に [name] を連結する。
String joinPath(String base, String name) {
  if (base.isEmpty) return name;
  final last = base[base.length - 1];
  if (last == '/' || last == '\\') return '$base$name';
  return '$base${Platform.pathSeparator}$name';
}

/// パスの末尾要素（ベース名）を返す。
String basenameOf(String path) {
  final normalized = path.replaceAll('\\', '/');
  final index = normalized.lastIndexOf('/');
  if (index < 0) return normalized;
  return normalized.substring(index + 1);
}
