import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'core/providers.dart';
import 'core/theme/daytool_theme.dart';
import 'features/auth/auth_controller.dart';
import 'features/auth/login_screen.dart';
import 'features/device_info/device_info_screen.dart';
import 'features/hub/hub_screen.dart';
import 'features/media_concat/presentation/media_concat_screen.dart';

class DaytoolApp extends ConsumerWidget {
  const DaytoolApp({
    super.key,
    this.mediaConcatBuilder,
    this.deviceInfoBuilder,
  });

  final WidgetBuilder? mediaConcatBuilder;
  final WidgetBuilder? deviceInfoBuilder;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(authControllerProvider);

    return MaterialApp(
      title: 'DAYTOOL',
      debugShowCheckedModeBanner: false,
      theme: DaytoolTheme.build(),
      locale: const Locale('ja', 'JP'),
      supportedLocales: const [Locale('ja', 'JP'), Locale('en', 'US')],
      localizationsDelegates: const [
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: _UnreadCrashAlertHost(
        child: switch (auth.status) {
          AuthStatus.loading => const Scaffold(
              backgroundColor: DaytoolColors.background,
              body: Center(
                child: SizedBox(
                  width: 24,
                  height: 24,
                  child: CircularProgressIndicator(
                    strokeWidth: 1.8,
                    color: DaytoolColors.ink,
                  ),
                ),
              ),
            ),
          AuthStatus.unauthenticated => const LoginScreen(),
          AuthStatus.authenticated => Builder(
              builder: (navContext) => HubScreen(
                onOpenMediaConcat: () {
                  Navigator.of(navContext).push(
                    MaterialPageRoute<void>(
                      builder:
                          mediaConcatBuilder ?? (_) => const MediaConcatScreen(),
                    ),
                  );
                },
                onOpenDeviceInfo: () {
                  Navigator.of(navContext).push(
                    MaterialPageRoute<void>(
                      builder:
                          deviceInfoBuilder ?? (_) => const DeviceInfoScreen(),
                    ),
                  );
                },
              ),
            ),
        },
      ),
    );
  }
}

/// Checks for unread native/Dart crash logs once on app startup and presents
/// a copyable diagnostic dialog so on-device crashes can be inspected without adb.
class _UnreadCrashAlertHost extends ConsumerStatefulWidget {
  const _UnreadCrashAlertHost({required this.child});

  final Widget child;

  @override
  ConsumerState<_UnreadCrashAlertHost> createState() =>
      _UnreadCrashAlertHostState();
}

class _UnreadCrashAlertHostState extends ConsumerState<_UnreadCrashAlertHost> {
  bool _checked = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _checkUnreadCrash());
  }

  Future<void> _checkUnreadCrash() async {
    if (_checked || !mounted) return;
    _checked = true;

    final channel = ref.read(diagnosticsChannelProvider);
    final report = await channel.getDiagnostics();
    if (!mounted || !report.hasUnreadCrash || report.lastCrashText.isEmpty) {
      return;
    }

    final copyText = report.buildCopyText();
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (dlgCtx) => AlertDialog(
        title: const Row(
          children: [
            Icon(Icons.bug_report_outlined, size: 19, color: DaytoolColors.danger),
            SizedBox(width: 8),
            Expanded(
              child: Text(
                '前回の強制終了ログを検出しました',
                style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
              ),
            ),
          ],
        ),
        content: SizedBox(
          width: double.maxFinite,
          height: report.looksLikeHardwareEncoderCrash ? 340 : 300,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (report.looksLikeHardwareEncoderCrash) ...[
                Container(
                  padding: const EdgeInsets.all(9),
                  margin: const EdgeInsets.only(bottom: 8),
                  decoration: BoxDecoration(
                    color: DaytoolColors.surface,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: DaytoolColors.warning, width: 0.8),
                  ),
                  child: const Text(
                    'ハードウェアエンコード（MediaCodec）中に異常終了した可能性があります。'
                    '書き出し設定の「ハードウェアエンコード優先」を OFF（SW固定）にすると回避できる場合があります。',
                    style: TextStyle(
                      fontSize: 11,
                      height: 1.4,
                      color: DaytoolColors.warning,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
                ),
              ],
              Expanded(
                child: Container(
                  padding: const EdgeInsets.all(10),
                  decoration: BoxDecoration(
                    color: DaytoolColors.surface,
                    borderRadius: BorderRadius.circular(8),
                    border: Border.all(color: DaytoolColors.border, width: 0.75),
                  ),
                  child: SingleChildScrollView(
                    child: SelectableText(
                      copyText,
                      style: DaytoolTheme.monoNumeric.copyWith(
                        fontSize: 10,
                        height: 1.4,
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
        actions: [
          OutlinedButton.icon(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: copyText));
              if (dlgCtx.mounted) {
                ScaffoldMessenger.of(dlgCtx).showSnackBar(
                  const SnackBar(content: Text('クラッシュログをコピーしました')),
                );
              }
            },
            icon: const Icon(Icons.copy_rounded, size: 15),
            label: const Text('コピー'),
          ),
          FilledButton(
            onPressed: () async {
              await channel.markCrashRead();
              ref.invalidate(diagnosticsReportProvider);
              if (dlgCtx.mounted) Navigator.of(dlgCtx).pop();
            },
            child: const Text('閉じる'),
          ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) => widget.child;
}
