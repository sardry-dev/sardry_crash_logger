// サニタイズ・リングバッファ・クラッシュロガー・ストアのテスト。

import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sardry_crash_logger/sardry_crash_logger.dart';

Future<Directory> _tempDir() async {
  final dir = await Directory.systemTemp.createTemp('sardry_crash_test_');
  addTearDown(() async {
    if (await dir.exists()) await dir.delete(recursive: true);
  });
  return dir;
}

String _join(String a, String b) => '$a${Platform.pathSeparator}$b';

Directory _crashDir(Directory support) =>
    Directory(_join(support.path, 'crash_logs'));

List<File> _crashLogFiles(Directory crashDir) {
  if (!crashDir.existsSync()) return const [];
  final namePattern = RegExp(r'^crash_\d{8}_\d{6}_\d{3}_[a-z]+(?:_\d+)?\.log$');
  return crashDir
      .listSync(followLinks: false)
      .whereType<File>()
      .where((f) => namePattern.hasMatch(f.uri.pathSegments.last))
      .toList();
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  final channelCalls = <MethodCall>[];

  setUp(() {
    CrashLogSanitizer.instance.resetForTest();
    RecentLogBuffer.instance
      ..setEnabled(false)
      ..clear();
    channelCalls.clear();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(const MethodChannel(crashLoggerChannelName), (
          call,
        ) async {
          channelCalls.add(call);
          return null;
        });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel(crashLoggerChannelName),
          null,
        );
    CrashLogSanitizer.instance.resetForTest();
    recentBufferCleanup();
  });

  group('CrashLoggerConfig', () {
    test('値の等価判定と既定値を持つ', () {
      const a = CrashLoggerConfig(
        appName: 'Demo',
        appInfo: '1.2.3',
        maxFiles: 7,
        burstWindow: Duration(milliseconds: 250),
        reportHeader: 'Demo Report',
      );
      const b = CrashLoggerConfig(
        appName: 'Demo',
        appInfo: '1.2.3',
        maxFiles: 7,
        burstWindow: Duration(milliseconds: 250),
        reportHeader: 'Demo Report',
      );
      const c = CrashLoggerConfig(appName: 'Other');
      expect(a, b);
      expect(a.hashCode, b.hashCode);
      expect(a, isNot(c));
      expect(const CrashLoggerConfig().maxFiles, maxCrashLogFiles);
      expect(maxCrashLogFiles, 20);
      expect(crashLoggerChannelName, 'sardry_crash_logger');
    });
  });

  group('CrashLogSanitizer', () {
    test('動的シークレットの生文字列・URL エンコード・小文字 %xx を置換する', () {
      const secret = 'Ab Cd+Ef';
      CrashLogSanitizer.instance.registerSecretProvider(() => [null, secret]);
      final encodedQuery = Uri.encodeQueryComponent(secret);
      final encodedComponent = Uri.encodeComponent(secret);
      final lower = encodedComponent.replaceAllMapped(
        RegExp(r'%[0-9A-F]{2}'),
        (m) => m[0]!.toLowerCase(),
      );
      expect(lower, isNot(encodedComponent));
      final result = CrashLogSanitizer.instance.sanitize(
        'raw=$secret query=$encodedQuery component=$encodedComponent '
        'lower=$lower',
      );
      for (final value in [secret, encodedQuery, encodedComponent, lower]) {
        expect(result, isNot(contains(value)), reason: value);
      }
      expect(result, contains('[REDACTED]'));
    });

    test('直近に見かけた旧トークンを保持し、8 件を超えると古いものから捨てる', () {
      var current = 'TokenOld000001';
      CrashLogSanitizer.instance.registerSecretProvider(() => [current]);
      expect(
        CrashLogSanitizer.instance.sanitize(current),
        isNot(contains(current)),
      );
      current = 'TokenNew000002';
      final mixed = CrashLogSanitizer.instance.sanitize(
        'old TokenOld000001 new TokenNew000002',
      );
      expect(mixed, isNot(contains('TokenOld000001')));
      expect(mixed, isNot(contains('TokenNew000002')));

      for (var i = 0; i < 8; i++) {
        current = 'TokenMore00000$i';
        CrashLogSanitizer.instance.sanitize(current);
      }
      expect(
        CrashLogSanitizer.instance.sanitize('TokenOld000001'),
        'TokenOld000001',
      );
    });

    test('8 文字未満をスキップし、プロバイダー例外でも落ちない', () {
      CrashLogSanitizer.instance.registerSecretProvider(
        () => [null, 'short12', '12345678'],
      );
      CrashLogSanitizer.instance.registerSecretProvider(
        () => throw StateError('provider failed'),
      );
      expect(
        CrashLogSanitizer.instance.sanitize('short12 12345678'),
        'short12 [REDACTED]',
      );
      CrashLogSanitizer.instance.clearSecretProviders();
      expect(
        CrashLogSanitizer.instance.sanitize('12345678 remains'),
        '12345678 remains',
      );
    });

    test('extraSecrets は 8 文字以上だけを生・エンコードで置換する', () {
      const secret = 'Extra Secret+Value';
      final encoded = Uri.encodeQueryComponent(secret);
      final result = sanitizeCrashLogText(
        'short=short12 raw=$secret enc=$encoded',
        extraSecrets: const ['short12', secret],
      );
      expect(result, contains('short=short12'));
      expect(result, isNot(contains(secret)));
      expect(result, isNot(contains(encoded)));
      expect(result, contains('[REDACTED]'));
    });

    test('認証ヘッダ・Cookie・JWT・URL 資格情報・クエリ・フラグメントをマスクする', () {
      final input = [
        'Authorization: Bearer headerSecret123',
        'Proxy-Authorization: Basic dXNlcjpwYXNz',
        'standalone Bearer standaloneSecret123',
        'Cookie: session=cookieSecret123; other=1',
        'Set-Cookie: sid=setCookieSecret123',
        'X-Api-Key: apiSecret123',
        'X-Auth-Token: hdrAuth123',
        'Authorization: Token schemeSecret123',
        'Proxy-Authorization: Digest username="u", response="digestSecret123"',
        'jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature12345',
        'https://user:pass@example.com/path?access_token=qAccess123&'
            'refresh_token=qRefresh123&id_token=qId123&loginToken=qLogin123&'
            'login_token=qLogin123&token=qToken123&code=qCode123&'
            'code_verifier=qVerifier123&client_secret=qClient123&'
            'secret=qSecret123&password=qPassword123&jwt=qJwt123&'
            'api_key=qApi123&token_type=Bearer',
        'https://example.com/cb#access_token=fragSecret123&token_type=Bearer',
        'https://tokenOnly123@example.com/path',
      ].join('\n');
      final out = sanitizeCrashLogText(input);
      for (final secret in [
        'headerSecret123',
        'dXNlcjpwYXNz',
        'standaloneSecret123',
        'cookieSecret123',
        'setCookieSecret123',
        'apiSecret123',
        'hdrAuth123',
        'schemeSecret123',
        'digestSecret123',
        'eyJhbGciOiJIUzI1NiJ9',
        'user:pass',
        'tokenOnly123',
        'qAccess123',
        'qRefresh123',
        'qId123',
        'qLogin123',
        'qToken123',
        'qCode123',
        'qVerifier123',
        'qClient123',
        'qSecret123',
        'qPassword123',
        'qJwt123',
        'qApi123',
        'fragSecret123',
      ]) {
        expect(out, isNot(contains(secret)), reason: secret);
      }
      expect(out, contains('Authorization: Bearer [REDACTED]'));
      expect(out, contains('Proxy-Authorization: Basic [REDACTED]'));
      expect(out, contains('Authorization: [REDACTED]'));
      expect(out, contains('https://[REDACTED]@example.com/path'));
      expect(
        out,
        contains(
          'https://example.com/cb#access_token=[REDACTED]&token_type=Bearer',
        ),
      );
      expect(out, contains('access_token=[REDACTED]'));
      expect(out, contains('token_type=Bearer'));
      expect(sanitizeCrashLogText(out), out);
    });

    test('JSON / Map / key=value / key: value / 引用符・エスケープ・配列をマスクする', () {
      const keys = [
        'access_token',
        'accessToken',
        'refresh_token',
        'refreshToken',
        'id_token',
        'idToken',
        'loginToken',
        'login_token',
        'jwt',
        'token',
        'auth_token',
        'authToken',
        'session_token',
        'sessionToken',
        'password',
        'passphrase',
        'passwd',
        'secret',
        'client_secret',
        'clientSecret',
        'recovery_key',
        'recoveryKey',
        'private_key',
        'privateKey',
        'code_verifier',
        'codeVerifier',
        'authorization',
        'cookie',
        'set-cookie',
        'session_key',
        'sessionKey',
        'key_material',
        'keyMaterial',
        'api_key',
        'apiKey',
        'api_token',
        'apiToken',
        'secret_key',
        'secretKey',
        'access_key',
        'accessKey',
        'signing_key',
        'signingKey',
        'passcode',
      ];
      for (final key in keys) {
        final value = 'SecretValue_$key';
        final json = sanitizeCrashLogText('{"$key": "$value"}');
        expect(json, isNot(contains(value)), reason: 'json $key: $json');
        expect(json, contains('[REDACTED]'));

        final map = sanitizeCrashLogText('{$key: $value}');
        expect(map, isNot(contains(value)), reason: 'map $key: $map');

        final kv = sanitizeCrashLogText('$key=$value');
        expect(kv, isNot(contains(value)), reason: 'kv $key: $kv');

        final colon = sanitizeCrashLogText('$key: $value');
        expect(colon, isNot(contains(value)), reason: 'colon $key: $colon');
      }

      final variants = [
        'Authorization: Bearer spacedBearerSecret extra',
        '{"X-Api-Key": "jsonXApiKeySecret"}',
        '{"X-Auth-Token": "jsonXAuthTokenSecret"}',
        '"password"="eqSecret123"',
        "'token'='eqSingleSecret123'",
        '"password": "esc\\"DoubleSecret123"',
        "'token': 'esc\\'SingleSecret123'",
        '"password": ["arrSecret1", "arrSecret2"]',
        '{"token": {"nested": "objSecret123"}}',
      ].join('\n');
      final out = sanitizeCrashLogText(variants);
      for (final secret in [
        'spacedBearerSecret',
        'jsonXApiKeySecret',
        'jsonXAuthTokenSecret',
        'eqSecret123',
        'eqSingleSecret123',
        'DoubleSecret123',
        'SingleSecret123',
        'arrSecret1',
        'arrSecret2',
        'objSecret123',
      ]) {
        expect(out, isNot(contains(secret)), reason: secret);
      }
      expect(out, contains('Authorization: Bearer [REDACTED]'));
      expect(out, contains('"password"="[REDACTED]"'));
      expect(out, contains("'token'='[REDACTED]'"));
      expect(sanitizeCrashLogText(out), out);
    });

    test(
      '非機密キー token_type / expires_in / token_endpoint / secretary は誤爆しない',
      () {
        const input =
            '{"token_type": "Bearer", "expires_in": 3600, '
            '"token_endpoint": "https://example.com/token", '
            '"secretary": "alice", "monkey": "value", '
            '"access_token": "realToken12345"}';
        final out = sanitizeCrashLogText(input);
        expect(out, contains('"token_type": "Bearer"'));
        expect(out, contains('"expires_in": 3600'));
        expect(out, contains('"token_endpoint": "https://example.com/token"'));
        expect(out, contains('"secretary": "alice"'));
        expect(out, contains('"monkey": "value"'));
        expect(out, isNot(contains('realToken12345')));
      },
    );

    test('PEM 秘密鍵（途中切れ含む）をマスクする', () {
      const pem =
          '-----BEGIN PRIVATE KEY-----\nABCdef123\n-----END PRIVATE KEY-----';
      final out = sanitizeCrashLogText('prefix $pem suffix');
      expect(out, isNot(contains('ABCdef123')));
      expect(out, isNot(contains('BEGIN PRIVATE KEY')));
      expect(out, contains('prefix [REDACTED] suffix'));

      final truncated = sanitizeCrashLogText(
        '-----BEGIN PRIVATE KEY-----\nABCdef123',
      );
      expect(truncated, '[REDACTED]');

      const rsaPem =
          '-----BEGIN RSA PRIVATE KEY-----\nRSAsecret\n'
          '-----END RSA PRIVATE KEY-----';
      expect(sanitizeCrashLogText(rsaPem), '[REDACTED]');
    });

    test('Matrix 固有トークンやリカバリーキーは既定ではマスクしない', () {
      const recovery =
          'EsTc 8mQ2 9xLp 3aVb 7nKd 2fGh 5rTy 6uJk 4wZx 1cMn 8pQr 9sTv';
      const input =
          'syt_abcdef123456 syr_abcdef123456 mat_abcdef123456 '
          'mar_abcdef123456 mda_abcdef123456 mct_abcdef123456 '
          'syg_abcdef123456 $recovery';
      expect(sanitizeCrashLogText(input), input);
    });

    test('追加パターンを純粋関数と CrashLogSanitizer の API で適用・消去できる', () {
      const raw = 'token syt_abcdef123456 and syr_abcdef123456';
      expect(sanitizeCrashLogText(raw), raw);

      final pattern = RegExp(r'\bsyt_[A-Za-z0-9_-]{8,}\b');
      final custom = sanitizeCrashLogText(raw, extraPatterns: [pattern]);
      expect(custom, isNot(contains('syt_abcdef123456')));
      expect(custom, contains('syr_abcdef123456'));

      CrashLogSanitizer.instance
        ..addPatterns([pattern, pattern, RegExp('')])
        ..addPatterns([RegExp(r'\bsyr_[A-Za-z0-9_-]{8,}\b')]);
      expect(CrashLogSanitizer.instance.customPatternSources, [
        pattern.pattern,
        RegExp(r'\bsyr_[A-Za-z0-9_-]{8,}\b').pattern,
      ]);
      final sanitized = CrashLogSanitizer.instance.sanitize(raw);
      expect(sanitized, isNot(contains('syt_abcdef123456')));
      expect(sanitized, isNot(contains('syr_abcdef123456')));
      expect(sanitized, contains('[REDACTED]'));

      CrashLogSanitizer.instance.clearCustomPatterns();
      expect(CrashLogSanitizer.instance.customPatternSources, isEmpty);
      expect(CrashLogSanitizer.instance.sanitize(raw), raw);
    });

    test('追加パターンは汎用ルールより前に適用され、Matrix リカバリーキーを全体マスクする', () {
      const recoveryKey =
          'EsTc 8mQ2 9xLp 3aVb 7nKd 2fGh 5rTy 6uJk 4wZx 1cMn 8pQr 9sTv';
      final pattern = RegExp(
        r'\bEs[1-9A-HJ-NP-Za-km-z]{2}(?:\s+[1-9A-HJ-NP-Za-km-z]{4}){11}\b|'
        r'\bEs[1-9A-HJ-NP-Za-km-z]{46}\b',
      );
      final groups = recoveryKey.split(' ');
      expect(groups, hasLength(12));

      void expectFullyMasked(String input, String expected) {
        final out = sanitizeCrashLogText(input, extraPatterns: [pattern]);
        expect(out, expected);
        expect(out, contains('[REDACTED]'));
        expect(out, isNot(contains('EsTc')));
        for (final group in groups) {
          expect(out, isNot(contains(group)), reason: group);
        }
      }

      expectFullyMasked(
        'recovery_key: $recoveryKey',
        'recovery_key: [REDACTED]',
      );
      expectFullyMasked('recoveryKey=$recoveryKey', 'recoveryKey=[REDACTED]');

      CrashLogSanitizer.instance.addPatterns([pattern]);
      for (final entry in {
        'recovery_key: $recoveryKey': 'recovery_key: [REDACTED]',
        'recoveryKey=$recoveryKey': 'recoveryKey=[REDACTED]',
      }.entries) {
        final out = CrashLogSanitizer.instance.sanitize(entry.key);
        expect(out, entry.value);
        expect(out, contains('[REDACTED]'));
        expect(out, isNot(contains('EsTc')));
        for (final group in groups) {
          expect(out, isNot(contains(group)), reason: group);
        }
      }
    });

    test('ホームサーバー・ユーザー ID・ルーム ID は残す', () {
      const input =
          'hs=matrix.example.org user=@alice:matrix.example.org '
          'room=!room123:matrix.example.org';
      expect(sanitizeCrashLogText(input), input);
    });

    test('2 MiB の入力でも線形時間で完了する', () {
      final big = 'a' * (2 * 1024 * 1024);
      final sw = Stopwatch()..start();
      final out = sanitizeCrashLogText(big);
      sw.stop();
      expect(out, big);
      expect(sw.elapsed, lessThan(const Duration(seconds: 5)));
    });

    test('病的な長い入力でも二乗時間にならず線形時間で完了する', () {
      final cases = <String>[
        'x-a-' * 20000,
        'x-${'a-' * 20000}',
        'eyJ' * 20000,
        'x-token' * 10000,
        '-----BEGIN PRIVATE KEY-----' * 5000,
      ];
      final total = Stopwatch()..start();
      for (final input in cases) {
        final sw = Stopwatch()..start();
        final out = sanitizeCrashLogText(input);
        sw.stop();
        expect(out, isNotEmpty);
        expect(
          sw.elapsed,
          lessThan(const Duration(seconds: 2)),
          reason: 'input prefix: ${input.substring(0, 20)}',
        );
      }
      total.stop();
      expect(total.elapsed, lessThan(const Duration(seconds: 5)));
    });

    test('スキーム境界の負の後読み後も通常の URL・ヘッダ・JWT をマスクする', () {
      final input = [
        'https://user:pass@example.com/start',
        'url=https://user2:pass2@example.com/eq',
        '(http://user3:pass3@example.com/paren)',
        '  ftp://user4:pass4@example.com/space',
        '"https://user5:pass5@example.com/quote"',
        "'https://user6:pass6@example.com/single'",
        'https://tokenOnly123@example.com/path',
        'X-Api-Key: apiSecret123',
        'prefix X-Auth-Token: hdrAuth123',
        'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature12345',
      ].join('\n');
      final out = sanitizeCrashLogText(input);
      for (final secret in [
        'user:pass',
        'user2:pass2',
        'user3:pass3',
        'user4:pass4',
        'user5:pass5',
        'user6:pass6',
        'tokenOnly123',
        'apiSecret123',
        'hdrAuth123',
        'eyJhbGciOiJIUzI1NiJ9',
      ]) {
        expect(out, isNot(contains(secret)), reason: secret);
      }
      expect(out, contains('https://[REDACTED]@example.com/start'));
      expect(out, contains('url=https://[REDACTED]@example.com/eq'));
      expect(out, contains('(http://[REDACTED]@example.com/paren)'));
      expect(out, contains('ftp://[REDACTED]@example.com/space'));
      expect(out, contains('"https://[REDACTED]@example.com/quote"'));
      expect(out, contains("'https://[REDACTED]@example.com/single'"));
    });
  });

  group('RecentLogBuffer', () {
    test('既定は無効で、200 行を保持し、無効化でクリアする', () {
      final buffer = RecentLogBuffer();
      expect(buffer.enabled, isFalse);
      buffer.add('ignored');
      expect(buffer.lines, isEmpty);

      buffer.setEnabled(true);
      for (var i = 0; i < 205; i++) {
        buffer.add('line $i');
      }
      final lines = buffer.lines;
      expect(lines, hasLength(200));
      expect(lines.first, 'line 5');
      expect(lines.last, 'line 204');
      expect(() => lines.add('x'), throwsUnsupportedError);

      buffer.add('x' * 5000);
      expect(buffer.lines.last.length, lessThan(5000));
      expect(buffer.lines.last, endsWith('…'));

      buffer.setEnabled(false);
      expect(buffer.lines, isEmpty);
      expect(buffer.enabled, isFalse);
    });

    test('投入時にサニタイズし、行数・行長の上限をカスタムできる', () {
      const secret = 'RawAccessToken_1234567890';
      CrashLogSanitizer.instance.registerSecretProvider(() => [secret]);
      final buffer = RecentLogBuffer(maxLines: 2, maxLineLength: 20);
      buffer.setEnabled(true);
      buffer.add('Authorization: Bearer $secret');
      buffer.add('second $secret');
      buffer.add('third');
      expect(buffer.lines, hasLength(2));
      expect(buffer.lines.first, isNot(contains(secret)));
      expect(buffer.lines.first, contains('[REDACTED]'));
      expect(buffer.snapshot(), buffer.lines);
    });

    test('切り詰め後の行は省略記号を含めて maxLineLength 以下に収まる', () {
      final buffer = RecentLogBuffer(maxLines: 5, maxLineLength: 20);
      buffer.setEnabled(true);
      buffer.add('x' * 100);
      expect(buffer.lines.single.length, lessThanOrEqualTo(20));
      expect(buffer.lines.single.length, 20);
      expect(buffer.lines.single, endsWith('…'));
      expect(buffer.lines.single, '${'x' * 19}…');

      final singleChar = RecentLogBuffer(maxLines: 5, maxLineLength: 1);
      singleChar.setEnabled(true);
      singleChar.add('abcdef');
      expect(singleChar.lines.single, '…');
      expect(singleChar.lines.single.length, lessThanOrEqualTo(1));
    });

    test('長い先頭行でもローテーションで押し出される前にシークレットを伏せる', () {
      const secret = 'LongLineRawToken_1234567890';
      CrashLogSanitizer.instance.registerSecretProvider(() => [secret]);
      final buffer = RecentLogBuffer(maxLines: 2, maxLineLength: 200);
      buffer.setEnabled(true);
      buffer.add('prefix Authorization: Bearer $secret ${'y' * 300}');
      buffer.add('second line');
      expect(buffer.lines, hasLength(2));
      expect(buffer.lines.first, isNot(contains(secret)));
      expect(buffer.lines.first, contains('[REDACTED]'));
      expect(buffer.lines.first.length, lessThanOrEqualTo(200));
      expect(buffer.lines.first, endsWith('…'));
    });

    test('maxLines と maxLineLength は正の値でなければならない', () {
      expect(
        () => RecentLogBuffer(maxLines: 0),
        throwsA(isA<AssertionError>()),
      );
      expect(
        () => RecentLogBuffer(maxLineLength: 0),
        throwsA(isA<AssertionError>()),
      );
      expect(
        () => RecentLogBuffer(maxLines: -1),
        throwsA(isA<AssertionError>()),
      );
      expect(
        () => RecentLogBuffer(maxLineLength: -1),
        throwsA(isA<AssertionError>()),
      );
    });
  });

  group('CrashLogger', () {
    test('既定は無効で、無効中はファイルもディレクトリも作らない', () async {
      final support = await _tempDir();
      final logger = CrashLogger(supportDirectoryProvider: () async => support);
      addTearDown(logger.resetForTest);
      expect(logger.enabled, isFalse);
      logger.handleZoneError(StateError('disabled'), StackTrace.current);
      expect(_crashDir(support).existsSync(), isFalse);

      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'Demo'),
        enabled: false,
      );
      expect(logger.enabled, isFalse);
      expect(_crashDir(support).existsSync(), isFalse);
      expect(File('${_crashDir(support).path}/.enabled').existsSync(), isFalse);
      final args = channelCalls.last.arguments as Map<Object?, Object?>;
      expect(channelCalls.last.method, 'configure');
      expect(args['enabled'], isFalse);
      expect(args['directory'], _crashDir(support).path);
      await logger.setEnabled(false);
      expect(_crashDir(support).existsSync(), isFalse);
    });

    test('有効化でマーカーを作成し、チャンネルへ全設定を送り、無効化で消す', () async {
      final support = await _tempDir();
      CrashLogSanitizer.instance.addPatterns([
        RegExp(r'\bapptoken_[A-Za-z0-9]+\b'),
      ]);
      final logger = CrashLogger(supportDirectoryProvider: () async => support);
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(
          appName: 'TestApp',
          appInfo: '1.2.3+4',
          maxFiles: 7,
        ),
        enabled: true,
      );
      final crashDir = _crashDir(support);
      expect(logger.enabled, isTrue);
      expect(crashDir.existsSync(), isTrue);
      expect(File('${crashDir.path}/.enabled').existsSync(), isTrue);

      expect(channelCalls.last.method, 'configure');
      final args = channelCalls.last.arguments as Map<Object?, Object?>;
      expect(args['enabled'], isTrue);
      expect(args['directory'], crashDir.path);
      expect(args['appName'], 'TestApp');
      expect(args['appInfo'], '1.2.3+4');
      expect(args['maxFiles'], 7);
      expect(args['extraPatterns'], [r'\bapptoken_[A-Za-z0-9]+\b']);

      await logger.setEnabled(false);
      expect(logger.enabled, isFalse);
      expect(File('${crashDir.path}/.enabled').existsSync(), isFalse);
      expect(
        (channelCalls.last.arguments as Map<Object?, Object?>)['enabled'],
        isFalse,
      );
    });

    test('直近ログとレポート全体の生シークレットをマスクする', () async {
      const token = 'RawAccessToken_1234567890';
      CrashLogSanitizer.instance.registerSecretProvider(() => [token]);
      final support = await _tempDir();
      final logger = CrashLogger(supportDirectoryProvider: () async => support);
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'SecureApp'),
        enabled: true,
      );

      RecentLogBuffer.instance.add('log token=$token');
      expect(RecentLogBuffer.instance.lines, isNotEmpty);
      expect(RecentLogBuffer.instance.lines.join('\n'), isNot(contains(token)));
      expect(RecentLogBuffer.instance.lines.join('\n'), contains('[REDACTED]'));

      logger.handleZoneError(
        StateError('zone failed with $token'),
        StackTrace.current,
      );
      final files = _crashLogFiles(_crashDir(support));
      expect(files, hasLength(1));
      final written = files.single.readAsStringSync();
      expect(written, isNot(contains(token)));
      expect(written, contains('[REDACTED]'));
      expect(written, contains('Source: zone'));
      expect(written, contains('Recent Logs (1):'));
      expect(written, contains('App: SecureApp'));
    });

    test('毎回別ファイルを排他作成し、同一ミリ秒は連番になる', () async {
      final support = await _tempDir();
      final fixed = DateTime.utc(2026, 1, 2, 3, 4, 5, 678);
      final logger = CrashLogger(
        supportDirectoryProvider: () async => support,
        clock: () => fixed,
      );
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'Demo'),
        enabled: true,
      );

      logger.handleZoneError(StateError('first'), StackTrace.current);
      logger.handleZoneError(StateError('second'), StackTrace.current);
      final crashDir = _crashDir(support);
      final names = _crashLogFiles(
        crashDir,
      ).map((f) => f.uri.pathSegments.last).toList()..sort();
      expect(names, [
        'crash_20260102_030405_678_zone.log',
        'crash_20260102_030405_678_zone_1.log',
      ]);
      expect(
        File('${crashDir.path}/${names[0]}').readAsStringSync(),
        contains('first'),
      );
      expect(
        File('${crashDir.path}/${names[1]}').readAsStringSync(),
        contains('second'),
      );
    });

    test('同名の壊れたシンボリックリンクがある場合は連番ファイルへ書き出す', () async {
      final support = await _tempDir();
      final fixed = DateTime.utc(2026, 1, 2, 3, 4, 5, 678);
      final logger = CrashLogger(
        supportDirectoryProvider: () async => support,
        clock: () => fixed,
      );
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'Demo'),
        enabled: true,
      );
      final crashDir = _crashDir(support);
      final linkPath = _join(
        crashDir.path,
        'crash_20260102_030405_678_zone.log',
      );
      final missingTarget = _join(support.path, 'does_not_exist.log');
      final link = Link(linkPath)..createSync(missingTarget);
      addTearDown(() {
        if (FileSystemEntity.typeSync(linkPath, followLinks: false) ==
            FileSystemEntityType.link) {
          Link(linkPath).deleteSync();
        }
      });
      expect(
        FileSystemEntity.typeSync(linkPath),
        FileSystemEntityType.notFound,
      );
      expect(
        FileSystemEntity.typeSync(linkPath, followLinks: false),
        FileSystemEntityType.link,
      );

      logger.handleZoneError(
        StateError('broken link boom'),
        StackTrace.current,
      );
      final expected = File(
        _join(crashDir.path, 'crash_20260102_030405_678_zone_1.log'),
      );
      expect(expected.existsSync(), isTrue);
      expect(expected.readAsStringSync(), contains('broken link boom'));
      expect(
        FileSystemEntity.typeSync(linkPath, followLinks: false),
        FileSystemEntityType.link,
      );
      expect(link.targetSync(), missingTarget);
    }, skip: Platform.isWindows);

    test('1 秒以内の同一シグネチャだけバースト抑止し、別エラーや 1 秒後は書き出す', () async {
      final support = await _tempDir();
      var now = DateTime.utc(2026, 2, 3, 4, 5, 6, 789);
      final logger = CrashLogger(
        supportDirectoryProvider: () async => support,
        clock: () => now,
      );
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'Demo'),
        enabled: true,
      );
      final crashDir = _crashDir(support);
      int countLogs() => _crashLogFiles(crashDir).length;

      final stack = StackTrace.fromString(
        '#0      testFunction (file.dart:10:2)',
      );
      logger.handleZoneError(StateError('same'), stack);
      now = now.add(const Duration(milliseconds: 500));
      logger.handleZoneError(StateError('same'), stack);
      expect(countLogs(), 1);

      logger.handleZoneError(StateError('different'), stack);
      expect(countLogs(), 2);

      now = now.add(const Duration(seconds: 2));
      logger.handleZoneError(StateError('same'), stack);
      expect(countLogs(), 3);
    });

    test('最新 maxFiles 件へローテーションし、.enabled・対象外・シンボリックリンクは残す', () async {
      final support = await _tempDir();
      var now = DateTime.utc(2026, 3, 4, 5, 6, 7, 0);
      final logger = CrashLogger(
        supportDirectoryProvider: () async => support,
        clock: () => now,
      );
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'Demo', maxFiles: 5),
        enabled: true,
      );
      final crashDir = _crashDir(support);
      final keepFile = File(_join(crashDir.path, 'keep.txt'))
        ..writeAsStringSync('keep');
      final marker = File(_join(crashDir.path, '.enabled'));
      final notes = File(_join(crashDir.path, 'crash_notes.log'))
        ..writeAsStringSync('notes');
      Link? link;
      File? linkTarget;
      if (!Platform.isWindows) {
        linkTarget = File(_join(support.path, 'outside.log'))
          ..writeAsStringSync('x');
        link = Link(_join(crashDir.path, 'crash_00000000_000000_000_zone.log'));
        link.createSync(linkTarget.path);
      }

      for (var i = 0; i < 9; i++) {
        now = now.add(const Duration(seconds: 2));
        logger.handleZoneError(StateError('error $i'), StackTrace.current);
      }
      final files = _crashLogFiles(crashDir);
      expect(files, hasLength(5));
      final allContent = files.map((f) => f.readAsStringSync()).join('\n');
      expect(allContent, contains('error 8'));
      expect(allContent, isNot(contains('error 0')));
      expect(marker.existsSync(), isTrue);
      expect(keepFile.existsSync(), isTrue);
      expect(notes.existsSync(), isTrue);
      if (link != null) {
        expect(link.existsSync(), isTrue);
        expect(linkTarget!.existsSync(), isTrue);
      }
    });

    test('再入防止ガードにより書き込み中の再帰呼び出しで無限ループしない', () async {
      final support = await _tempDir();
      final logger = CrashLogger(supportDirectoryProvider: () async => support);
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'Demo'),
        enabled: true,
      );
      CrashLogSanitizer.instance.registerSecretProvider(() {
        logger.handleZoneError(StateError('reentrant'), StackTrace.current);
        return ['ReentrantSecret123'];
      });
      logger.handleZoneError(
        StateError('outer ReentrantSecret123'),
        StackTrace.current,
      );
      final logs = _crashLogFiles(_crashDir(support));
      expect(logs, hasLength(1));
      expect(
        logs.single.readAsStringSync(),
        isNot(contains('ReentrantSecret123')),
      );
    });

    test('FlutterError と PlatformDispatcher を捕捉し、元のハンドラへ委譲する', () async {
      final support = await _tempDir();
      final logger = CrashLogger(supportDirectoryProvider: () async => support);
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'Demo'),
        enabled: true,
      );

      final originalFlutter = FlutterError.onError;
      final originalPlatform = PlatformDispatcher.instance.onError;
      addTearDown(() {
        logger.uninstallHandlersForTest();
        FlutterError.onError = originalFlutter;
        PlatformDispatcher.instance.onError = originalPlatform;
      });

      var flutterDelegated = 0;
      FlutterError.onError = (details) => flutterDelegated++;
      var platformDelegated = 0;
      PlatformDispatcher.instance.onError = (error, stack) {
        platformDelegated++;
        return true;
      };

      logger.installHandlers(config: const CrashLoggerConfig(appName: 'Demo'));
      FlutterError.onError!(
        FlutterErrorDetails(
          exception: StateError('flutter boom'),
          library: 'test library',
          context: ErrorDescription('test context'),
          stack: StackTrace.current,
        ),
      );
      expect(flutterDelegated, 1);
      final handled = PlatformDispatcher.instance.onError!(
        StateError('platform boom'),
        StackTrace.current,
      );
      expect(handled, isTrue);
      expect(platformDelegated, 1);

      final contents = _crashLogFiles(_crashDir(support))
          .map((f) => f.readAsStringSync())
          .join('\n');
      expect(contents, contains('Source: flutter'));
      expect(contents, contains('test library'));
      expect(contents, contains('test context'));
      expect(contents, contains('Source: platform'));
    });

    test('無効時は元のハンドラへ委譲するだけでファイルを作らない', () async {
      final support = await _tempDir();
      final logger = CrashLogger(supportDirectoryProvider: () async => support);
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'Demo'),
        enabled: false,
      );
      final originalFlutter = FlutterError.onError;
      addTearDown(() {
        logger.uninstallHandlersForTest();
        FlutterError.onError = originalFlutter;
      });
      var delegated = 0;
      FlutterError.onError = (details) => delegated++;
      logger.installHandlers(config: const CrashLoggerConfig(appName: 'Demo'));
      FlutterError.onError!(FlutterErrorDetails(exception: StateError('x')));
      expect(delegated, 1);
      expect(_crashDir(support).existsSync(), isFalse);
    });

    test('runWithCrashLogging は Zone のエラーを捕捉する', () async {
      final support = await _tempDir();
      await CrashLogger.instance.initializeForTest(
        supportDirectory: support,
        enabled: true,
        config: const CrashLoggerConfig(appName: 'ZoneApp'),
      );
      addTearDown(CrashLogger.instance.resetForTest);
      await runWithCrashLogging(() async {
        throw StateError('zone boom');
      });
      final logs = _crashLogFiles(_crashDir(support));
      expect(logs, hasLength(1));
      final contents = logs.single.readAsStringSync();
      expect(contents, contains('zone boom'));
      expect(contents, contains('Source: zone'));
      expect(contents, contains('App: ZoneApp'));
    });

    test('ローテーションは連番を数値で並べ、非対象の crash_notes.log を残す', () async {
      final support = await _tempDir();
      final fixed = DateTime.utc(2026, 1, 1, 0, 0, 0);
      final logger = CrashLogger(
        supportDirectoryProvider: () async => support,
        clock: () => fixed,
      );
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'Demo'),
        enabled: true,
      );
      final crashDir = _crashDir(support);
      const base = 'crash_20260101_000000_000_zone';
      for (var i = 0; i < 25; i++) {
        final suffix = i == 0 ? '' : '_$i';
        File('${crashDir.path}/$base$suffix.log').writeAsStringSync('old $i');
      }
      final notes = File('${crashDir.path}/crash_notes.log')
        ..writeAsStringSync('notes');
      logger.handleZoneError(StateError('latest'), StackTrace.current);
      expect(File('${crashDir.path}/${base}_2.log').existsSync(), isFalse);
      expect(File('${crashDir.path}/${base}_10.log').existsSync(), isTrue);
      expect(File('${crashDir.path}/${base}_25.log').existsSync(), isTrue);
      expect(notes.existsSync(), isTrue);
      final names = _crashLogFiles(crashDir)
          .map((f) => f.uri.pathSegments.last)
          .toList();
      expect(names.where((n) => n.startsWith(base)).length, maxCrashLogFiles);
    });

    test('setEnabled の連続呼び出しは最新の状態へ収束する', () async {
      final support = await _tempDir();
      final gate = Completer<Directory>();
      final logger = CrashLogger(supportDirectoryProvider: () => gate.future);
      addTearDown(logger.resetForTest);
      final first = logger.setEnabled(true);
      await Future<void>.value();
      final second = logger.setEnabled(false);
      gate.complete(support);
      await Future.wait([first, second]);
      expect(logger.enabled, isFalse);
      expect(File('${_crashDir(support).path}/.enabled').existsSync(), isFalse);
      expect(
        (channelCalls.last.arguments as Map<Object?, Object?>)['enabled'],
        isFalse,
      );
    });

    test('recordCrash は任意ソースで記録できる', () async {
      final support = await _tempDir();
      final logger = CrashLogger(supportDirectoryProvider: () async => support);
      addTearDown(logger.resetForTest);
      await logger.initialize(
        config: const CrashLoggerConfig(appName: 'ManualApp'),
        enabled: true,
      );
      logger.recordCrash(
        StateError('manual boom'),
        stackTrace: StackTrace.fromString('#0 manual (file.dart:1:1)'),
        source: CrashLogSource.manual,
      );
      final logs = _crashLogFiles(_crashDir(support));
      expect(logs, hasLength(1));
      final contents = logs.single.readAsStringSync();
      expect(contents, contains('manual boom'));
      expect(contents, contains('Source: manual'));
    });
  });

  group('CrashLogStore', () {
    Future<Directory> prepareStoreDir() async {
      final support = await _tempDir();
      await _crashDir(support).create(recursive: true);
      return support;
    }

    test('resolveDirectory は保存先を返し、存在しなくても作成しない', () async {
      final support = await _tempDir();
      final store = CrashLogStore(
        supportDirectoryProvider: () async => support,
      );
      final dir = await store.resolveDirectory();
      expect(dir.path, _crashDir(support).path);
      expect(dir.existsSync(), isFalse);
    });

    test('listLogs は crash_*.log のみを新しい順・数値連番順に返す', () async {
      final support = await prepareStoreDir();
      final crashDir = _crashDir(support);
      const stamp = '20260101_000000_000';
      File('${crashDir.path}/crash_${stamp}_zone_2.log').writeAsStringSync('2');
      File('${crashDir.path}/crash_${stamp}_zone_10.log')
          .writeAsStringSync('ten');
      File('${crashDir.path}/crash_20260102_010203_004_flutter.log')
          .writeAsStringSync('new');
      File('${crashDir.path}/crash_notes.log').writeAsStringSync('notes');
      File('${crashDir.path}/.enabled').writeAsStringSync('1');
      File('${crashDir.path}/other.log').writeAsStringSync('other');
      if (!Platform.isWindows) {
        final target = File('${support.path}/target.log')
          ..writeAsStringSync('link target');
        Link('${crashDir.path}/crash_20260103_010203_004_platform.log')
            .createSync(target.path);
      }

      final store = CrashLogStore(
        supportDirectoryProvider: () async => support,
      );
      final logs = await store.listLogs();
      expect(logs.map((e) => e.fileName).toList(), [
        'crash_20260102_010203_004_flutter.log',
        'crash_${stamp}_zone_10.log',
        'crash_${stamp}_zone_2.log',
      ]);
      expect(logs.first.source, 'flutter');
      expect(logs.first.timestamp, DateTime.utc(2026, 1, 2, 1, 2, 3, 4));
      expect(logs.first.sizeBytes, 3);
      expect(logs[1].source, 'zone');
      expect(logs[1].sizeBytes, 3);
      expect(logs[2].sizeBytes, 1);
      expect(logs[1], isNot(logs[2]));
      expect(
        logs[1] ==
            CrashLogEntry(
              path: logs[1].path,
              fileName: logs[1].fileName,
              source: logs[1].source,
              timestamp: logs[1].timestamp,
              sizeBytes: logs[1].sizeBytes,
            ),
        isTrue,
      );
      expect(
        logs[1].hashCode,
        CrashLogEntry(
          path: logs[1].path,
          fileName: logs[1].fileName,
          source: logs[1].source,
          timestamp: logs[1].timestamp,
          sizeBytes: logs[1].sizeBytes,
        ).hashCode,
      );
    });

    test('readLog は 2 MiB 上限を守り、本文をサニタイズし、不正 UTF-8 を許容する', () async {
      final support = await prepareStoreDir();
      final crashDir = _crashDir(support);
      final small = File('${crashDir.path}/crash_20260101_000000_000_zone.log');
      const token = 'SuperSecretToken123456';
      small.writeAsStringSync('Authorization: Bearer $token password=hunter2');
      final store = CrashLogStore(
        supportDirectoryProvider: () async => support,
      );
      final entries = await store.listLogs();
      final text = await store.readLog(entries.single);
      expect(text, isNot(contains(token)));
      expect(text, isNot(contains('hunter2')));
      expect(text, contains('[REDACTED]'));

      CrashLogSanitizer.instance.registerSecretProvider(
        () => ['DynamicReadSecret123'],
      );
      small.writeAsStringSync('raw DynamicReadSecret123', flush: true);
      final reread = await store.readLog(entries.single);
      expect(reread, isNot(contains('DynamicReadSecret123')));
      expect(reread, contains('[REDACTED]'));

      small.writeAsBytesSync(
        List<int>.filled(maxCrashLogReadBytes + 1, 0x61),
        flush: true,
      );
      await expectLater(
        store.readLog(entries.single),
        throwsA(isA<FileSystemException>()),
      );
      small.writeAsBytesSync(
        List<int>.filled(maxCrashLogReadBytes, 0x61),
        flush: true,
      );
      expect(
        (await store.readLog(entries.single)).length,
        maxCrashLogReadBytes,
      );
      small.writeAsBytesSync([0x41, 0xff, 0xfe, 0x42], flush: true);
      final malformed = await store.readLog(entries.single);
      expect(malformed, startsWith('A'));
      expect(malformed, endsWith('B'));
      expect(malformed, contains('\uFFFD'));
    });

    test(
      'deleteLog / deleteAllLogs は crash_*.log のみ削除し .enabled と他ファイルを残す',
      () async {
        final support = await prepareStoreDir();
        final crashDir = _crashDir(support);
        final log1 = File('${crashDir.path}/crash_20260101_000000_000_zone.log')
          ..writeAsStringSync('a');
        final log2 = File('${crashDir.path}/crash_20260102_000000_000_zone.log')
          ..writeAsStringSync('b');
        final marker = File('${crashDir.path}/.enabled')
          ..writeAsStringSync('1');
        final keep = File('${crashDir.path}/keep.txt')..writeAsStringSync('k');
        final notes = File('${crashDir.path}/crash_notes.log')
          ..writeAsStringSync('notes');
        Link? link;
        File? linkTarget;
        if (!Platform.isWindows) {
          linkTarget = File('${support.path}/outside.log')
            ..writeAsStringSync('outside');
          link = Link('${crashDir.path}/crash_20260103_000000_000_zone.log')
            ..createSync(linkTarget.path);
        }
        final store = CrashLogStore(
          supportDirectoryProvider: () async => support,
        );
        final entries = await store.listLogs();
        expect(entries, hasLength(2));
        await store.deleteLog(entries.firstWhere((e) => e.path == log1.path));
        expect(log1.existsSync(), isFalse);
        expect(log2.existsSync(), isTrue);

        // 厳密なファイル名・通常ファイルでない対象は削除しない。
        await store.deleteLog(
          CrashLogEntry(
            path: keep.path,
            fileName: 'keep.txt',
            source: 'manual',
            timestamp: DateTime.utc(2026),
            sizeBytes: 1,
          ),
        );
        expect(keep.existsSync(), isTrue);
        if (link != null) {
          await store.deleteLog(
            CrashLogEntry(
              path: link.path,
              fileName: 'crash_20260103_000000_000_zone.log',
              source: 'zone',
              timestamp: DateTime.utc(2026, 1, 3),
              sizeBytes: 7,
            ),
          );
          expect(link.existsSync(), isTrue);
          expect(linkTarget!.existsSync(), isTrue);
        }

        await store.deleteAllLogs();
        expect(log2.existsSync(), isFalse);
        expect(marker.existsSync(), isTrue);
        expect(keep.existsSync(), isTrue);
        expect(notes.existsSync(), isTrue);
        if (link != null) {
          expect(link.existsSync(), isTrue);
          expect(linkTarget!.existsSync(), isTrue);
        }
      },
    );

    test('偽造された CrashLogEntry でディレクトリ外のファイルを読み書きできない', () async {
      final support = await prepareStoreDir();
      final crashDir = _crashDir(support);
      final outside = File(
        _join(support.path, 'crash_20260101_000000_000_zone.log'),
      )..writeAsStringSync('outside secret');
      final forged = CrashLogEntry(
        path: outside.path,
        fileName: 'crash_20260101_000000_000_zone.log',
        source: 'zone',
        timestamp: DateTime.utc(2026, 1, 1),
        sizeBytes: 14,
      );
      final store = CrashLogStore(
        supportDirectoryProvider: () async => support,
      );
      await expectLater(
        store.readLog(forged),
        throwsA(isA<FileSystemException>()),
      );
      await store.deleteLog(forged);
      expect(outside.existsSync(), isTrue);
      expect(outside.readAsStringSync(), 'outside secret');

      final inside = File(
        _join(crashDir.path, 'crash_20260101_000000_000_zone.log'),
      )..writeAsStringSync('inside content');
      expect(await store.readLog(forged), 'inside content');
      await store.deleteLog(forged);
      expect(inside.existsSync(), isFalse);
      expect(outside.existsSync(), isTrue);
      expect(outside.readAsStringSync(), 'outside secret');
    });

    test('readLog は crash_*.log 以外のファイル名を拒否する', () async {
      final support = await prepareStoreDir();
      final crashDir = _crashDir(support);
      final keep = File(_join(crashDir.path, 'keep.txt'))
        ..writeAsStringSync('secret keep');
      final store = CrashLogStore(
        supportDirectoryProvider: () async => support,
      );
      final entry = CrashLogEntry(
        path: keep.path,
        fileName: 'keep.txt',
        source: 'manual',
        timestamp: DateTime.utc(2026),
        sizeBytes: 11,
      );
      await expectLater(
        store.readLog(entry),
        throwsA(isA<FileSystemException>()),
      );
      expect(keep.existsSync(), isTrue);
    });

    test('readLog はシンボリックリンクや存在しないファイルを拒否する', () async {
      final support = await prepareStoreDir();
      final crashDir = _crashDir(support);
      final target = File('${support.path}/outside.log')
        ..writeAsStringSync('outside secret');
      final missingPath = '${crashDir.path}/crash_20260101_000000_000_zone.log';
      final store = CrashLogStore(
        supportDirectoryProvider: () async => support,
      );
      final entry = CrashLogEntry(
        path: missingPath,
        fileName: 'crash_20260101_000000_000_zone.log',
        source: 'zone',
        timestamp: DateTime.utc(2026, 1, 1, 0, 0, 0),
        sizeBytes: 15,
      );
      await expectLater(
        store.readLog(entry),
        throwsA(isA<FileSystemException>()),
      );
      if (!Platform.isWindows) {
        Link(missingPath).createSync(target.path);
        await expectLater(
          store.readLog(entry),
          throwsA(isA<FileSystemException>()),
        );
        expect(target.existsSync(), isTrue);
      }
    });
  });
}

void recentBufferCleanup() {
  RecentLogBuffer.instance
    ..setEnabled(false)
    ..clear();
}
