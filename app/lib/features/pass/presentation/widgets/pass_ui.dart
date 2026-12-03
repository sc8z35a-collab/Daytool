import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../../../core/theme/daytool_theme.dart';
import '../../data/pass_models.dart';
import '../../state/pass_controller.dart';
import '../../state/pass_secure_buffer.dart';
import 'pass_secure_keypad.dart';
import 'pass_strength_meter.dart';

/// PASS screens have no on-screen back button (Android back / gesture only, see
/// PassShellScreen): `automaticallyImplyLeading` is always false.
class PassScaffold extends StatelessWidget {
  const PassScaffold({
    super.key,
    required this.title,
    required this.body,
    this.actions = const [],
    this.floatingActionButton,
    this.bottom,
  });

  final String title;
  final Widget body;
  final List<Widget> actions;
  final Widget? floatingActionButton;
  final Widget? bottom;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: DaytoolColors.background,
      appBar: AppBar(
        automaticallyImplyLeading: false,
        title: Text(title),
        actions: [...actions, const SizedBox(width: 6)],
      ),
      floatingActionButton: floatingActionButton,
      bottomNavigationBar: bottom,
      body: SafeArea(child: body),
    );
  }
}

class PassBanner extends StatelessWidget {
  const PassBanner({super.key, required this.icon, required this.text, this.color = DaytoolColors.inkSecondary, this.trailing});

  final IconData icon;
  final String text;
  final Color color;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 9),
      decoration: BoxDecoration(
        color: DaytoolColors.surface,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: color == DaytoolColors.inkSecondary ? DaytoolColors.border : color, width: 0.8),
      ),
      child: Row(
        children: [
          Icon(icon, size: 16, color: color),
          const SizedBox(width: 8),
          Expanded(child: Text(text, style: TextStyle(fontSize: 12, height: 1.4, color: color))),
          ?trailing,
        ],
      ),
    );
  }
}

Future<bool> showPassConfirm(
  BuildContext context, {
  required String title,
  required String body,
  String confirm = 'OK',
  bool danger = false,
}) async {
  final r = await showDialog<bool>(
    context: context,
    builder: (dlg) => AlertDialog(
      scrollable: true,
      title: Text(title, style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600)),
      content: Text(body, style: const TextStyle(fontSize: 12.5, height: 1.5)),
      actions: [
        TextButton(onPressed: () => Navigator.of(dlg).pop(false), child: const Text('キャンセル')),
        FilledButton(
          key: const ValueKey('pass_confirm_ok'),
          style: danger ? FilledButton.styleFrom(backgroundColor: DaytoolColors.danger) : null,
          onPressed: () => Navigator.of(dlg).pop(true),
          child: Text(confirm),
        ),
      ],
    ),
  );
  return r ?? false;
}

void showPassSnack(BuildContext context, String text) {
  final m = ScaffoldMessenger.maybeOf(context);
  m?.hideCurrentSnackBar();
  m?.showSnackBar(SnackBar(content: Text(text)));
}

/// Collects a secret on the PASS keypad in a bottom sheet. With [judge], the 4-level gauge
/// is shown and only blue / green values can be submitted. Returns a copy of the bytes
/// (the caller passes it to PassChannel, which wipes it) or null.
Future<Uint8List?> showPassKeypadPrompt(
  BuildContext context, {
  required String title,
  String? subtitle,
  int maxChars = 24,
  int minChars = 1,
  bool judge = false,
  bool allowSpace = false,
  PassKeypadMode initialMode = PassKeypadMode.lower,
  String submitLabel = '決定',
}) {
  return showModalBottomSheet<Uint8List>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    builder: (sheet) => _PassKeypadPromptSheet(
      title: title,
      subtitle: subtitle,
      maxChars: maxChars,
      minChars: minChars,
      judge: judge,
      allowSpace: allowSpace,
      initialMode: initialMode,
      submitLabel: submitLabel,
    ),
  );
}

class _PassKeypadPromptSheet extends ConsumerStatefulWidget {
  const _PassKeypadPromptSheet({
    required this.title,
    required this.subtitle,
    required this.maxChars,
    required this.minChars,
    required this.judge,
    required this.allowSpace,
    required this.initialMode,
    required this.submitLabel,
  });

  final String title;
  final String? subtitle;
  final int maxChars;
  final int minChars;
  final bool judge;
  final bool allowSpace;
  final PassKeypadMode initialMode;
  final String submitLabel;

  @override
  ConsumerState<_PassKeypadPromptSheet> createState() => _PassKeypadPromptSheetState();
}

class _PassKeypadPromptSheetState extends ConsumerState<_PassKeypadPromptSheet> {
  final _buffer = PassSecureBuffer();
  late final PassController _passController;
  PassJudgeWatcher? _watcher;
  PassJudgeResult? _judge;
  bool _submitted = false;

  @override
  void initState() {
    super.initState();
    _passController = ref.read(passControllerProvider.notifier);
    _passController.registerWiper(_wipe);
    _buffer.addListener(_rebuild);
    if (widget.judge) {
      _watcher = PassJudgeWatcher(ref: ref, buffer: _buffer, onResult: (r) {
        if (mounted) setState(() => _judge = r);
      });
    }
  }

  void _wipe() {
    _buffer.clear();
    if (mounted) setState(() => _judge = null);
  }

  void _rebuild() {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    _passController.unregisterWiper(_wipe);
    _watcher?.dispose();
    _buffer.removeListener(_rebuild);
    _buffer.dispose();
    super.dispose();
  }

  bool get _canSubmit {
    if (_submitted || _buffer.charLength < widget.minChars) return false;
    if (widget.judge) return _judge?.canRegister ?? false;
    return true;
  }

  @override
  Widget build(BuildContext context) {
    return SafeArea(
      top: false,
      child: SingleChildScrollView(
        padding: EdgeInsets.fromLTRB(16, 14, 16, 16 + MediaQuery.viewInsetsOf(context).bottom),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(widget.title, style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
            if (widget.subtitle != null) ...[
              const SizedBox(height: 4),
              Text(widget.subtitle!, style: const TextStyle(fontSize: 12, color: DaytoolColors.inkSecondary, height: 1.4)),
            ],
            const SizedBox(height: 10),
            PassSecretDisplay(buffer: _buffer, hint: 'PASS キーパッドで入力', maxChars: widget.maxChars),
            if (widget.judge) ...[
              const SizedBox(height: 8),
              PassStrengthMeter(result: _judge),
            ],
            const SizedBox(height: 10),
            PassSecureKeypad(
              buffer: _buffer,
              maxChars: widget.maxChars,
              allowSpace: widget.allowSpace,
              initialMode: widget.initialMode,
              submitLabel: widget.submitLabel,
              submitEnabled: _canSubmit,
              onSubmit: () {
                if (!_canSubmit) return;
                _submitted = true;
                final copy = _buffer.takeCopy();
                _buffer.clear();
                final nav = Navigator.of(context);
                if ((ModalRoute.of(context)?.isCurrent ?? false) && nav.canPop()) {
                  nav.pop(copy);
                } else {
                  copy.fillRange(0, copy.length, 0);
                }
              },
            ),
          ],
        ),
      ),
    );
  }
}

/// Small progress overlay for slow native work (Argon2id, backups).
Future<T> runWithPassProgress<T>(BuildContext context, String label, Future<T> Function() work) async {
  final nav = Navigator.of(context, rootNavigator: true);
  final themes = InheritedTheme.capture(from: context, to: nav.context);
  final route = DialogRoute<void>(
    context: nav.context,
    barrierDismissible: false,
    themes: themes,
    builder: (_) => PopScope(
      canPop: false,
      child: AlertDialog(
        scrollable: true,
        content: Row(
          children: [
            const SizedBox(width: 22, height: 22, child: CircularProgressIndicator(strokeWidth: 2, color: DaytoolColors.ink)),
            const SizedBox(width: 14),
            Expanded(child: Text(label, style: const TextStyle(fontSize: 13))),
          ],
        ),
      ),
    ),
  );
  unawaited(nav.push(route));
  try {
    return await work();
  } finally {
    if (nav.mounted && route.isActive) {
      nav.removeRoute(route);
    }
  }
}
