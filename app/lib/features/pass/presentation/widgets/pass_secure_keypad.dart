import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../../../../core/theme/daytool_theme.dart';
import '../../state/pass_secure_buffer.dart';

enum PassKeypadMode { lower, upper, digits, symbols }

/// Visual jitter applied once per keypad instance (idea B): the layout order never
/// changes, but its position, gaps and key width move by a few millimetres every time
/// the keypad is shown, spreading finger smudges instead of wearing one pattern.
class PassKeypadShift {
  const PassKeypadShift({required this.dx, required this.dy, required this.gap, required this.widthScale});

  final double dx;
  final double dy;
  final double gap;
  final double widthScale;

  /// ~1 mm = 6.3 logical px: up to about ±2 mm horizontally and ±1.3 mm vertically.
  factory PassKeypadShift.random(math.Random rng) => PassKeypadShift(
        dx: (rng.nextDouble() * 2 - 1) * 12,
        dy: (rng.nextDouble() * 2 - 1) * 8,
        gap: 3 + rng.nextDouble() * 3,
        widthScale: 0.94 + rng.nextDouble() * 0.06,
      );

  static const none = PassKeypadShift(dx: 0, dy: 0, gap: 4, widthScale: 1);
}

/// Fixed-layout PASS keypad for ASCII secrets (master password, backup passphrase,
/// recovery code, protected values). It never uses a system IME: no keylogging
/// keyboard, no learning dictionary, no prediction. No key preview popups, no haptics,
/// no click sounds.
class PassSecureKeypad extends StatefulWidget {
  const PassSecureKeypad({
    super.key,
    required this.buffer,
    this.maxChars = 24,
    this.allowSpace = false,
    this.onSubmit,
    this.submitLabel = '決定',
    this.submitEnabled = true,
    this.random,
    this.initialMode = PassKeypadMode.lower,
    this.modes = PassKeypadMode.values,
  });

  final PassSecureBuffer buffer;
  final int maxChars;
  final bool allowSpace;
  final VoidCallback? onSubmit;
  final String submitLabel;
  final bool submitEnabled;

  /// Source of the per-instance shift (tests pass a seeded generator).
  final math.Random? random;
  final PassKeypadMode initialMode;
  final List<PassKeypadMode> modes;

  static const lowerRows = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
  static const upperRows = ['QWERTYUIOP', 'ASDFGHJKL', 'ZXCVBNM'];
  static const digitRows = ['1234567890'];
  static const symbolRows = [r'!"#$%&' "'" '()*', r'+,-./:;<=>?', r'@[\]^_`{|}~'];

  @override
  State<PassSecureKeypad> createState() => PassSecureKeypadState();
}

class PassSecureKeypadState extends State<PassSecureKeypad> {
  late PassKeypadMode _mode = widget.modes.contains(widget.initialMode)
      ? widget.initialMode
      : (widget.modes.isNotEmpty ? widget.modes.first : widget.initialMode);
  late final PassKeypadShift shift = PassKeypadShift.random(widget.random ?? math.Random.secure());

  @override
  void didUpdateWidget(covariant PassSecureKeypad oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.modes.isNotEmpty && !widget.modes.contains(_mode)) {
      _mode = widget.modes.contains(widget.initialMode) ? widget.initialMode : widget.modes.first;
    }
  }

  List<String> get _rows => switch (_mode) {
        PassKeypadMode.lower => PassSecureKeypad.lowerRows,
        PassKeypadMode.upper => PassSecureKeypad.upperRows,
        PassKeypadMode.digits => PassSecureKeypad.digitRows,
        PassKeypadMode.symbols => PassSecureKeypad.symbolRows,
      };

  void _press(String ch) {
    if (widget.buffer.charLength >= widget.maxChars) return;
    widget.buffer.add(ch);
  }

  String _modeLabel(PassKeypadMode m) => switch (m) {
        PassKeypadMode.lower => 'abc',
        PassKeypadMode.upper => 'ABC',
        PassKeypadMode.digits => '123',
        PassKeypadMode.symbols => '#+=',
      };

  Widget _key(String label, VoidCallback? onTap, {Key? key, double flex = 1, bool dark = false, IconData? icon, String? semantics}) {
    return Expanded(
      flex: (flex * 10).round(),
      child: Padding(
        padding: EdgeInsets.all(shift.gap / 2),
        child: Semantics(
          button: true,
          label: semantics ?? label,
          child: Material(
            color: dark ? DaytoolColors.ink : DaytoolColors.background,
            borderRadius: BorderRadius.circular(7),
            child: InkWell(
              key: key,
              // No click sound / vibration: nothing an observer can count.
              enableFeedback: false,
              borderRadius: BorderRadius.circular(7),
              onTap: onTap,
              child: Container(
                constraints: const BoxConstraints(minHeight: 42),
                padding: const EdgeInsets.symmetric(horizontal: 2, vertical: 4),
                alignment: Alignment.center,
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(7),
                  border: Border.all(color: DaytoolColors.border, width: 0.75),
                ),
                child: icon != null
                    ? Icon(icon, size: 18, color: dark ? DaytoolColors.background : DaytoolColors.ink)
                    : FittedBox(
                        fit: BoxFit.scaleDown,
                        child: Text(
                          label,
                          maxLines: 1,
                          style: TextStyle(
                            fontSize: label.length > 1 ? 12.5 : 17,
                            fontWeight: FontWeight.w500,
                            color: dark ? DaytoolColors.background : DaytoolColors.ink,
                            fontFamily: label.length == 1 ? 'monospace' : null,
                          ),
                        ),
                      ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final rows = _rows;
    return LayoutBuilder(
      builder: (context, constraints) {
        final availWidth = constraints.maxWidth.isFinite ? constraints.maxWidth : MediaQuery.sizeOf(context).width;
        final width = (availWidth * shift.widthScale).clamp(0.0, availWidth);
        final maxDx = ((availWidth - width) / 2).clamp(0.0, double.infinity);
        final clampedDx = shift.dx.clamp(-maxDx, maxDx);
        return Padding(
          padding: EdgeInsets.symmetric(vertical: shift.dy.abs()),
          child: Transform.translate(
            offset: Offset(clampedDx, shift.dy),
            child: Align(
              alignment: Alignment.center,
              child: Container(
                key: const ValueKey('pass_secure_keypad'),
                width: width,
                padding: const EdgeInsets.all(4),
                decoration: BoxDecoration(
                  color: DaytoolColors.surface,
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: DaytoolColors.border, width: 0.75),
                ),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    for (final row in rows)
                      Row(
                        children: [
                          for (final ch in row.split(''))
                            _key(ch, () => _press(ch), key: ValueKey('pass_key_$ch')),
                        ],
                      ),
                    Row(
                      children: [
                        for (final m in widget.modes)
                          _key(
                            _modeLabel(m),
                            () => setState(() => _mode = m),
                            key: ValueKey('pass_key_mode_${m.name}'),
                            dark: m == _mode,
                            semantics: '${_modeLabel(m)} に切り替え',
                          ),
                        if (widget.allowSpace)
                          _key('空白', () => _press(' '), key: const ValueKey('pass_key_space'), flex: 1.4),
                        _key('', widget.buffer.backspace, key: const ValueKey('pass_key_backspace'), icon: Icons.backspace_outlined, semantics: '1文字削除'),
                      ],
                    ),
                    if (widget.onSubmit != null)
                      Row(
                        children: [
                          _key(
                            widget.submitLabel,
                            widget.submitEnabled ? widget.onSubmit : null,
                            key: const ValueKey('pass_key_submit'),
                            dark: widget.submitEnabled,
                          ),
                        ],
                      ),
                  ],
                ),
              ),
            ),
          ),
        );
      },
    );
  }
}

/// Masked view of a [PassSecureBuffer]: dots only; press and hold to see the text.
class PassSecretDisplay extends StatefulWidget {
  const PassSecretDisplay({super.key, required this.buffer, this.hint = '', this.maxChars});

  final PassSecureBuffer buffer;
  final String hint;
  final int? maxChars;

  @override
  State<PassSecretDisplay> createState() => _PassSecretDisplayState();
}

class _PassSecretDisplayState extends State<PassSecretDisplay> with WidgetsBindingObserver {
  bool _peek = false;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    widget.buffer.addListener(_onBufferChanged);
  }

  @override
  void didUpdateWidget(covariant PassSecretDisplay oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.buffer != widget.buffer) {
      oldWidget.buffer.removeListener(_onBufferChanged);
      widget.buffer.addListener(_onBufferChanged);
      _peek = false;
    }
  }

  void _onBufferChanged() {
    if (_peek && widget.buffer.isEmpty && mounted) {
      setState(() => _peek = false);
    }
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state != AppLifecycleState.resumed && _peek && mounted) {
      setState(() => _peek = false);
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    widget.buffer.removeListener(_onBufferChanged);
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: widget.buffer,
      builder: (context, _) {
        final n = widget.buffer.charLength;
        final peeking = _peek && n > 0;
        final text = n == 0 ? widget.hint : (peeking ? widget.buffer.reveal() : '•' * n);
        return Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
          decoration: BoxDecoration(
            color: DaytoolColors.surface,
            borderRadius: BorderRadius.circular(8),
            border: Border.all(color: DaytoolColors.border, width: 0.75),
          ),
          child: Row(
            children: [
              Expanded(
                child: ExcludeSemantics(
                  child: Text(
                    text,
                    key: const ValueKey('pass_secret_display'),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: DaytoolTheme.monoNumeric.copyWith(
                      fontSize: 15,
                      letterSpacing: peeking ? 0.5 : 2,
                      color: n == 0 ? DaytoolColors.inkMuted : DaytoolColors.ink,
                    ),
                  ),
                ),
              ),
              if (widget.maxChars != null)
                Text('$n/${widget.maxChars}', style: DaytoolTheme.monoNumeric.copyWith(fontSize: 11, color: DaytoolColors.inkMuted)),
              const SizedBox(width: 6),
              Listener(
                behavior: HitTestBehavior.opaque,
                onPointerDown: (_) {
                  if (widget.buffer.isNotEmpty) setState(() => _peek = true);
                },
                onPointerUp: (_) => setState(() => _peek = false),
                onPointerCancel: (_) => setState(() => _peek = false),
                child: Semantics(
                  button: true,
                  label: '押している間だけ表示',
                  child: Padding(
                    padding: const EdgeInsets.all(4),
                    child: Tooltip(
                      message: '押している間だけ表示',
                      triggerMode: TooltipTriggerMode.manual,
                      child: Icon(
                        peeking ? Icons.visibility_outlined : Icons.visibility_off_outlined,
                        key: const ValueKey('pass_secret_peek_btn'),
                        size: 18,
                        color: DaytoolColors.inkSecondary,
                      ),
                    ),
                  ),
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}
