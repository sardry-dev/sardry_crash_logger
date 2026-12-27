# sardry_crash_logger

Flutter アプリ向けの汎用クラッシュログプラグインです。Dart のエラー捕捉、
Android / Linux / Windows のネイティブクラッシュ捕捉、直近ログのリングバッファ、
機密情報のサニタイズ、保存済みログの一覧・閲覧・削除を提供します。

アプリ固有の UI（ファイル保存ダイアログやフォルダを開く処理）や設定ストレージ、
Matrix 固有のトークン規則は含みません。必要な場合はアプリ側で追加できます。

## 特徴

- **3 経路のクラッシュ捕捉**
  - Dart: `FlutterError.onError` / `PlatformDispatcher.instance.onError` / `runZonedGuarded`
  - Android: 未処理例外を `java.lang.Thread.UncaughtExceptionHandler` で捕捉
  - Linux: `SIGSEGV` / `SIGABRT` / `SIGFPE` / `SIGILL` / `SIGBUS` を捕捉
  - Windows: `SetUnhandledExceptionFilter` で未処理例外を捕捉
- **アプリ側ネイティブコード変更不要**
  - Android はマニフェストの `ContentProvider`（`CrashLogInitProvider`）で自動初期化
  - Linux / Windows はプラグイン登録時に自動でハンドラを導入
- **機密情報のサニタイズ（多層防御）**
  - Layer 1: アプリが登録した実行時シークレット（URL エンコード・小文字 `%xx` を含む完全一致置換）
  - Layer 2: 認証ヘッダ、Cookie、JWT、URL 資格情報・クエリ・フラグメント、
    JSON / Map / key=value、PEM 秘密鍵（途中で切れたものを含む）
  - アプリ固有の追加パターンは `CrashLogSanitizer.addPatterns` または
    `sanitizeCrashLogText` の `extraPatterns` で登録し、汎用の Layer 2 ルールより前に適用
- **安全なファイル管理**
  - クラッシュごとに排他作成（`O_EXCL` / `CREATE_NEW` / `createSync(exclusive: true)`）
  - 厳密なファイル名フィルタと数値連番ソートによる最新件数ローテーション
  - `.enabled` マーカー、対象外ファイル、シンボリックリンクを保護
- **2 MiB 上限のログ読み込み**（`RandomAccessFile.readSync` による有界読み込み、
  不正 UTF-8 の許容、読み込み時の最終サニタイズ）

## 依存関係

- Dart SDK: `^3.14.2`
- 実行時依存: `flutter`, `path_provider: ^2.1.6`, `meta: ^1.19.0`
- Android: `compileSdk 36`, `minSdk 30`, Java 17 / Kotlin 2.4.20 / AGP 9.3.1
- Linux: CMake 3.10+、GTK / GLib（Flutter Linux 標準環境）
- Windows: CMake 3.14+、Visual Studio（C++17、`dbghelp.lib` / `shell32.lib` /
  `version.lib` / `ole32.lib`）

`sardry_crash_logger` は `publish_to: 'none'` の社内・アプリ組み込み用パッケージです。

## セットアップ

### 1. 依存に追加

```yaml
dependencies:
  sardry_crash_logger:
    path: ../sardry_crash_logger
```

### 2. アプリ起動時の初期化

`WidgetsFlutterBinding.ensureInitialized()` の後に設定を初期化し、
`main()` を `runWithCrashLogging` で包みます。

```dart
import 'dart:io';

import 'package:flutter/widgets.dart';
import 'package:sardry_crash_logger/sardry_crash_logger.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  const config = CrashLoggerConfig(
    appName: 'MyApp',
    appInfo: '1.2.3+4',
    maxFiles: 20,
  );

  // 任意: 実行時シークレットを登録する。
  CrashLogSanitizer.instance.registerSecretProvider(() => [getCurrentToken()]);

  // 任意: アプリ固有のトークン形式を追加する。
  CrashLogSanitizer.instance.addPatterns([
    RegExp(r'\bapptoken_[A-Za-z0-9_-]{16,}\b'),
  ]);

  await CrashLogger.instance.initialize(config: config, enabled: true);
  CrashLogger.instance.installHandlers(config: config);

  await runWithCrashLogging(() async {
    runApp(const MyApp());
  });
}
```

有効／無効を切り替える場合は `await CrashLogger.instance.setEnabled(false)` を呼びます。
無効化すると `RecentLogBuffer` 内の行もクリアされ、ネイティブ層の `.enabled` マーカーも
削除されます。

### 3. ネイティブ設定の同期

有効状態・保存先ディレクトリ・`appName`・`appInfo`・`maxFiles`・`extraPatterns` は
MethodChannel `sardry_crash_logger` の `configure` で各ネイティブ層へ送られます。

- Android: `extraPatterns` を最大 64 件・各 4096 文字までコンパイルし、
  ネイティブクラッシュログの書き出し時に適用
- Linux / Windows: 有効状態・保存先・`appName`・`appInfo`・`maxFiles` を反映
  （`extraPatterns` は受け取らず、ネイティブクラッシュファイルの書き出し時には
  適用されません。`extraPatterns` は Dart が生成するレポートでは Dart 層の
  サニタイズで適用され、ネイティブクラッシュファイルは `CrashLogStore.readLog`
  の読み込み時最終サニタイズで適用されます）

## 保存先とファイル名

保存先は `getApplicationSupportDirectory()/crash_logs` です。ネイティブ層の既定保存先は
次の通りです。

- Android: `<filesDir>/crash_logs`
- Linux: `<g_get_user_data_dir()>/<g_get_prgname()>/crash_logs`
- Windows: `<RoamingAppData>/<CompanyName>/<ProductName>/crash_logs`
  （バージョン情報が無い場合は実行ファイル名へフォールバック）

ファイル名は次の形式です。

```text
crash_<YYYYMMDD>_<HHMMSS>_<mmm>_<source>[_<seq>].log
```

`<source>` は `flutter` / `platform` / `zone` / `android` / `linux` / `windows` / `manual`
などで、同じミリ秒に複数発生した場合は `_1`, `_2`, ... の連番が付きます。
ローテーションは数値連番で古いものから削除し、最新 `maxFiles` 件を保持します。
`.enabled`、`crash_*.log` 以外のファイル、シンボリックリンクは削除しません。

## サニタイズ API

### 実行時シークレット（Layer 1）

```dart
CrashLogSanitizer.instance.registerSecretProvider(() => [accessToken]);
```

- 8 文字未満の値は無視されます
- 直近に見かけた最大 8 件を保持し、古いものから置き換えます
- 生文字列・`Uri.encodeQueryComponent`・`Uri.encodeComponent`・小文字 `%xx` の各表記を置換します
- プロバイダーが例外を投げてもサニタイズは継続します
- `clearSecretProviders()` で登録と保持値を消去できます

### 追加パターン（Layer 2 の拡張）

```dart
CrashLogSanitizer.instance.addPatterns([
  RegExp(r'syt_[A-Za-z0-9_-]+'),
]);

final sources = CrashLogSanitizer.instance.customPatternSources;
CrashLogSanitizer.instance.clearCustomPatterns();
```

`addPatterns` は空パターンと重複を無視します。`customPatternSources` は `configure` で
ネイティブ層へ送信される正規表現ソースの一覧です（Android のネイティブ書き出しで利用）。

追加パターンは Layer 1 の動的シークレット置換と PEM 秘密鍵のマスクの後、汎用の
Layer 2 ルールより前に適用されます。そのため、`recovery_key: EsTc ...` のような
複数トークンの秘密値も、汎用の key=value ルールによる先頭トークンだけの部分マスクではなく、
パターン全体が `[REDACTED]` に置き換えられます。

### 純粋関数

```dart
final sanitized = sanitizeCrashLogText(
  text,
  extraSecrets: [token],
  extraPatterns: [RegExp(r'apptoken_[A-Za-z0-9_-]+')],
);
```

## 直近ログバッファ

```dart
final buffer = RecentLogBuffer(); // 既定は無効、最大 200 行、1 行 2000 文字
buffer.setEnabled(true);
buffer.add('Authorization: Bearer secretToken123');
final lines = buffer.lines; // 投入時にサニタイズ済み
```

アプリ全体で共有する場合は `RecentLogBuffer.instance` を使います。
`CrashLogger` は既定でこれを参照し、クラッシュレポートに直近ログ（最大 200 行）を添えます。

## 保存済みログの閲覧・削除

`CrashLogStore` は一覧・読み込み・削除のみを提供します。エクスポートやフォルダを開く
UI はアプリ側で `resolveDirectory()` と `readLog()` を使って実装してください。

```dart
final store = CrashLogStore();

final directory = await store.resolveDirectory();
final entries = await store.listLogs(); // 新しい順、数値連番ソート
if (entries.isNotEmpty) {
  final text = await store.readLog(entries.first); // 2 MiB 上限、最終サニタイズ済み
  await store.deleteLog(entries.first);
}
await store.deleteAllLogs(); // crash_*.log のみ削除、.enabled は保持
```

- `readLog` は 2 MiB を超えるファイルを `FileSystemException` で拒否します
- 読み込みは上限 + 1 バイトに制限し、ファイルサイズ変更の競合でも全量展開しません
- `deleteLog` / `deleteAllLogs` は厳密な `crash_*.log` のみを対象にし、
  シンボリックリンクや `.enabled` を削除しません

## テストと静的解析

```bash
flutter pub get
dart format --output=none --set-exit-if-changed lib test
flutter analyze
flutter test -j "$(nproc)"
```

Linux のネイティブハンドラ単体のコンパイル確認:

```bash
g++ -std=c++14 -Wall -Werror -Wextra \
  -c linux/crash_handler.cc -o /tmp/sardry_crash_logger_handler.o \
  $(pkg-config --cflags glib-2.0)
```

## ライセンス

MIT License。詳細は [LICENSE](LICENSE) を参照してください。
