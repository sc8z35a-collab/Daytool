import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import '../security/secua_z1.dart';
import '../theme/daytool_theme.dart';

/// Precision monochrome motion constants for DAYTOOL.
class DaytoolMotion {
  const DaytoolMotion._();

  static const Duration fast = Duration(milliseconds: 160);
  static const Duration standard = Duration(milliseconds: 260);
  static const Duration emphasized = Duration(milliseconds: 420);
  static const Duration pageTransition = Duration(milliseconds: 300);

  static const Curve snappy = Cubic(0.2, 0.9, 0.2, 1.0);
  static const Curve smooth = Curves.easeOutCubic;
  static const Curve emphasizedCurve = Curves.easeOutExpo;

  static bool reduceMotion(BuildContext context) {
    final mq = MediaQuery.maybeOf(context);
    return (mq?.disableAnimations ?? false) || (mq?.accessibleNavigation ?? false);
  }
}

double _safeUnitProgress(double value) =>
    value.isFinite ? value.clamp(0.0, 1.0) : 0.0;

/// Refined shared-axis monochrome page route (subtle slide + fade + micro scale).
class DaytoolPageRoute<T> extends PageRouteBuilder<T> {
  DaytoolPageRoute({
    required WidgetBuilder builder,
    super.settings,
  }) : super(
          transitionDuration: DaytoolMotion.pageTransition,
          reverseTransitionDuration: const Duration(milliseconds: 230),
          pageBuilder: (context, animation, secondaryAnimation) => builder(context),
          transitionsBuilder: (context, animation, secondaryAnimation, child) {
            if (DaytoolMotion.reduceMotion(context)) {
              return child;
            }
            return _DaytoolPageTransition(
              animation: animation,
              child: child,
            );
          },
        );
}

class _DaytoolPageTransition extends StatefulWidget {
  const _DaytoolPageTransition({
    required this.animation,
    required this.child,
  });

  final Animation<double> animation;
  final Widget child;

  @override
  State<_DaytoolPageTransition> createState() => _DaytoolPageTransitionState();
}

class _DaytoolPageTransitionState extends State<_DaytoolPageTransition> {
  late CurvedAnimation _curved;
  late Animation<double> _fade;
  late Animation<Offset> _slide;
  late Animation<double> _scale;

  static final Animatable<double> _fadeTween = CurveTween(
    curve: const Interval(0.0, 0.72, curve: Curves.easeOut),
  );
  static final Animatable<Offset> _slideTween = Tween<Offset>(
    begin: const Offset(0.05, 0.0),
    end: Offset.zero,
  );
  static final Animatable<double> _scaleTween = Tween<double>(
    begin: 0.985,
    end: 1.0,
  );

  void _initAnimations() {
    _curved = CurvedAnimation(
      parent: widget.animation,
      curve: DaytoolMotion.snappy,
      reverseCurve: Curves.easeInCubic,
    );
    _fade = widget.animation.drive(_fadeTween);
    _slide = _curved.drive(_slideTween);
    _scale = _curved.drive(_scaleTween);
  }

  @override
  void initState() {
    super.initState();
    _initAnimations();
  }

  @override
  void didUpdateWidget(covariant _DaytoolPageTransition oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.animation != widget.animation) {
      _curved.dispose();
      _initAnimations();
    }
  }

  @override
  void dispose() {
    _curved.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return FadeTransition(
      opacity: _fade,
      child: SlideTransition(
        position: _slide,
        child: ScaleTransition(scale: _scale, child: widget.child),
      ),
    );
  }
}

/// Spring-like micro press feedback wrapper with optional haptic tap.
class DaytoolPressable extends StatefulWidget {
  const DaytoolPressable({
    super.key,
    required this.child,
    this.onTap,
    this.onLongPress,
    this.enabled = true,
    this.pressedScale = 0.975,
    this.haptic = true,
    this.borderRadius = const BorderRadius.all(Radius.circular(10)),
  });

  final Widget child;
  final VoidCallback? onTap;
  final VoidCallback? onLongPress;
  final bool enabled;
  final double pressedScale;
  final bool haptic;
  final BorderRadius borderRadius;

  @override
  State<DaytoolPressable> createState() => _DaytoolPressableState();
}

class _DaytoolPressableState extends State<DaytoolPressable> {
  bool _pressed = false;

  bool get _isActive =>
      widget.enabled && (widget.onTap != null || widget.onLongPress != null);

  void _setPressed(bool next) {
    if ((next && !_isActive) || _pressed == next) return;
    setState(() => _pressed = next);
  }

  @override
  void didUpdateWidget(covariant DaytoolPressable oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (!_isActive && _pressed) {
      _pressed = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final active = _isActive;
    final reduced = DaytoolMotion.reduceMotion(context);
    final safeScale =
        widget.pressedScale.isFinite && widget.pressedScale > 0
            ? widget.pressedScale
            : 1.0;

    return AnimatedScale(
      scale: (_pressed && !reduced) ? safeScale : 1.0,
      duration: const Duration(milliseconds: 110),
      curve: DaytoolMotion.snappy,
      child: Material(
        color: Colors.transparent,
        borderRadius: widget.borderRadius,
        child: InkWell(
          borderRadius: widget.borderRadius,
          onTapDown: active ? (_) => _setPressed(true) : null,
          onTapCancel: () => _setPressed(false),
          onTapUp: (_) => _setPressed(false),
          onTap: active && widget.onTap != null
              ? () {
                  if (widget.haptic) HapticFeedback.selectionClick();
                  widget.onTap!();
                }
              : null,
          onLongPress: active && widget.onLongPress != null
              ? () {
                  if (widget.haptic) HapticFeedback.mediumImpact();
                  widget.onLongPress!();
                }
              : null,
          child: widget.child,
        ),
      ),
    );
  }
}

/// Choreographed staggered fade+slide entrance for cards and sections.
class StaggeredEntrance extends StatefulWidget {
  const StaggeredEntrance({
    super.key,
    required this.child,
    this.index = 0,
    this.baseDelayMs = 45,
    this.offsetY = 12.0,
  });

  final Widget child;
  final int index;
  final int baseDelayMs;
  final double offsetY;

  @override
  State<StaggeredEntrance> createState() => _StaggeredEntranceState();
}

class _StaggeredEntranceState extends State<StaggeredEntrance>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;
  late final Animation<double> _opacity;
  late final Animation<double> _translateY;
  Timer? _delayTimer;
  bool _started = false;

  @override
  void initState() {
    super.initState();
    final safeOffsetY = widget.offsetY.isFinite ? widget.offsetY : 0.0;
    _ctrl = AnimationController(
      vsync: this,
      duration: DaytoolMotion.emphasized,
    );
    _opacity = _ctrl.drive(
      CurveTween(curve: const Interval(0.0, 0.75, curve: Curves.easeOut)),
    );
    _translateY = _ctrl.drive(
      Tween<double>(begin: safeOffsetY, end: 0.0)
          .chain(CurveTween(curve: DaytoolMotion.snappy)),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_started) return;
    _started = true;
    if (DaytoolMotion.reduceMotion(context)) {
      _ctrl.value = 1.0;
    } else {
      final safeIdx = widget.index < 0 ? 0 : widget.index;
      final safeBase = widget.baseDelayMs < 0 ? 0 : widget.baseDelayMs;
      final delayMs = (safeIdx * safeBase).clamp(0, 320);
      final delay = Duration(milliseconds: delayMs);
      if (delay == Duration.zero) {
        _ctrl.forward();
      } else {
        _delayTimer = Timer(delay, () {
          if (mounted) _ctrl.forward();
        });
      }
    }
  }

  @override
  void dispose() {
    _delayTimer?.cancel();
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: _ctrl,
      builder: (context, child) => Opacity(
        opacity: _opacity.value,
        child: Transform.translate(
          offset: Offset(0, _translateY.value),
          child: child,
        ),
      ),
      child: widget.child,
    );
  }
}

/// Smooth rolling cross-fade transition for changing numeric metrics (file size, %, FPS, ETA).
class AnimatedMetricText extends StatelessWidget {
  const AnimatedMetricText(
    this.text, {
    super.key,
    required this.style,
    this.textAlign,
  });

  final String text;
  final TextStyle style;
  final TextAlign? textAlign;

  @override
  Widget build(BuildContext context) {
    if (DaytoolMotion.reduceMotion(context)) {
      return Text(text, style: style, textAlign: textAlign);
    }
    return AnimatedSwitcher(
      duration: DaytoolMotion.fast,
      switchInCurve: DaytoolMotion.snappy,
      switchOutCurve: Curves.easeIn,
      layoutBuilder: (currentChild, previousChildren) => Stack(
        alignment: textAlign == TextAlign.right
            ? Alignment.centerRight
            : (textAlign == TextAlign.center ? Alignment.center : Alignment.centerLeft),
        children: [
          ...previousChildren,
          ?currentChild,
        ],
      ),
      transitionBuilder: (child, animation) => FadeTransition(
        opacity: animation,
        child: SlideTransition(
          position: Tween<Offset>(
            begin: const Offset(0, 0.14),
            end: Offset.zero,
          ).animate(animation),
          child: child,
        ),
      ),
      child: Text(
        text,
        key: ValueKey<String>(text),
        style: style,
        textAlign: textAlign,
      ),
    );
  }
}

/// Smooth accordion container for "カスタマイズ" and "その他" expandable setting sections.
class AnimatedAccordion extends StatelessWidget {
  const AnimatedAccordion({
    super.key,
    required this.expanded,
    required this.child,
  });

  final bool expanded;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final reduced = DaytoolMotion.reduceMotion(context);
    return AnimatedSize(
      duration: reduced ? Duration.zero : DaytoolMotion.standard,
      curve: DaytoolMotion.snappy,
      alignment: Alignment.topCenter,
      child: expanded
          ? AnimatedOpacity(
              duration: reduced ? Duration.zero : DaytoolMotion.fast,
              opacity: 1.0,
              child: child,
            )
          : const SizedBox.shrink(),
    );
  }
}

/// Minimalist animated 2x2 geometric DAYTOOL brand mark for Login & App Info screens.
class DaytoolBrandMark extends StatefulWidget {
  const DaytoolBrandMark({
    super.key,
    this.size = 44,
    this.animate = true,
  });

  final double size;
  final bool animate;

  @override
  State<DaytoolBrandMark> createState() => _DaytoolBrandMarkState();
}

class _DaytoolBrandMarkState extends State<DaytoolBrandMark>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 3600),
    );
  }

  void _syncAnimation() {
    final shouldRun = widget.animate && !DaytoolMotion.reduceMotion(context);
    if (shouldRun) {
      if (!_ctrl.isAnimating) _ctrl.repeat();
    } else {
      if (_ctrl.isAnimating) _ctrl.stop();
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _syncAnimation();
  }

  @override
  void didUpdateWidget(covariant DaytoolBrandMark oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.animate != widget.animate) {
      _syncAnimation();
    }
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final reduced = DaytoolMotion.reduceMotion(context) || !widget.animate;
    final safeSize = widget.size.isFinite && widget.size > 0 ? widget.size : 44.0;
    return SizedBox(
      width: safeSize,
      height: safeSize,
      child: AnimatedBuilder(
        animation: _ctrl,
        builder: (_, _) => CustomPaint(
          painter: _DaytoolBrandMarkPainter(phase: reduced ? 0.0 : _ctrl.value),
        ),
      ),
    );
  }
}

class _DaytoolBrandMarkPainter extends CustomPainter {
  const _DaytoolBrandMarkPainter({required this.phase});

  final double phase;

  @override
  void paint(Canvas canvas, Size size) {
    final dim = math.min(size.width, size.height);
    if (!dim.isFinite || dim <= 2.0) return;
    final originX = (size.width - dim) / 2;
    final originY = (size.height - dim) / 2;
    final gap = dim * 0.11;
    final cell = (dim - gap * 3) / 2;
    if (cell <= 0) return;
    final radius = Radius.circular(dim * 0.14);

    final borderPaint = Paint()
      ..color = DaytoolColors.borderStrong
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1.0;

    canvas.drawRRect(
      RRect.fromRectAndRadius(
        Rect.fromLTWH(originX + 0.5, originY + 0.5, dim - 1, dim - 1),
        Radius.circular(dim * 0.24),
      ),
      borderPaint,
    );

    final offsets = [
      Offset(originX + gap, originY + gap),
      Offset(originX + gap * 2 + cell, originY + gap),
      Offset(originX + gap, originY + gap * 2 + cell),
      Offset(originX + gap * 2 + cell, originY + gap * 2 + cell),
    ];

    for (var i = 0; i < 4; i++) {
      final wave = 0.5 + 0.5 * math.sin((phase * 2 * math.pi) - (i * math.pi / 2));
      final fillAlpha = i == 0 ? 1.0 : (0.14 + wave * 0.72);
      final paint = Paint()
        ..color = DaytoolColors.ink.withValues(alpha: fillAlpha)
        ..style = PaintingStyle.fill;
      final rect = Rect.fromLTWH(offsets[i].dx, offsets[i].dy, cell, cell);
      canvas.drawRRect(RRect.fromRectAndRadius(rect, radius), paint);
    }
  }

  @override
  bool shouldRepaint(covariant _DaytoolBrandMarkPainter oldDelegate) =>
      oldDelegate.phase != phase;
}

/// Multi-layer concentric radar scan & shield-check morph motion graphic for Security Audit.
class SecurityRadarGraphic extends StatefulWidget {
  const SecurityRadarGraphic({
    super.key,
    required this.scanning,
    required this.progress,
    required this.status, // 'scanning' | 'safe' | 'warning' | 'critical'
    this.size = 136,
  });

  final bool scanning;
  final double progress;
  final String status;
  final double size;

  @override
  State<SecurityRadarGraphic> createState() => _SecurityRadarGraphicState();
}

class _SecurityRadarGraphicState extends State<SecurityRadarGraphic>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 2200),
    );
  }

  void _syncAnimation() {
    final shouldRun = widget.scanning && !DaytoolMotion.reduceMotion(context);
    if (shouldRun) {
      if (!_ctrl.isAnimating) _ctrl.repeat();
    } else {
      if (_ctrl.isAnimating) _ctrl.stop();
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _syncAnimation();
  }

  @override
  void didUpdateWidget(covariant SecurityRadarGraphic oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.scanning != widget.scanning) {
      _syncAnimation();
    }
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final reduced = DaytoolMotion.reduceMotion(context);
    final safeSize = widget.size.isFinite && widget.size > 0 ? widget.size : 136.0;
    return SizedBox(
      width: safeSize,
      height: safeSize,
      child: AnimatedBuilder(
        animation: _ctrl,
        builder: (_, _) => CustomPaint(
          painter: _SecurityRadarPainter(
            phase: reduced || !widget.scanning ? 0.25 : _ctrl.value,
            scanning: widget.scanning,
            progress: _safeUnitProgress(widget.progress),
            status: widget.status,
          ),
        ),
      ),
    );
  }
}

class _SecurityRadarPainter extends CustomPainter {
  const _SecurityRadarPainter({
    required this.phase,
    required this.scanning,
    required this.progress,
    required this.status,
  });

  final double phase;
  final bool scanning;
  final double progress;
  final String status;

  @override
  void paint(Canvas canvas, Size size) {
    final dim = math.min(size.width, size.height);
    if (!dim.isFinite || dim <= 4.0) return;
    final center = Offset(size.width / 2, size.height / 2);
    final maxR = dim * 0.46;

    final primaryColor = switch (status) {
      'critical' => DaytoolColors.danger,
      'warning' => DaytoolColors.warning,
      _ => DaytoolColors.ink,
    };

    // Concentric radar rings
    for (var i = 1; i <= 4; i++) {
      final r = maxR * (i / 4.0);
      final ringPaint = Paint()
        ..color = primaryColor.withValues(alpha: scanning ? (0.07 + i * 0.03) : 0.10)
        ..style = PaintingStyle.stroke
        ..strokeWidth = i == 4 ? 1.1 : 0.75;
      canvas.drawCircle(center, r, ringPaint);
    }

    // TEPPEKI: one segment per defense layer, lit as each layer is checked
    final segmentR = math.max(1.0, math.min(maxR + 5, dim / 2 - 2));
    _paintLayerSegments(
      canvas,
      center,
      segmentR,
      primaryColor,
    );

    if (scanning) {
      // Sweeping radar gradient arc
      final sweepAngle = phase * 2 * math.pi;
      final sweepPaint = Paint()
        ..shader = SweepGradient(
          startAngle: 0,
          endAngle: math.pi * 0.7,
          colors: [
            primaryColor.withValues(alpha: 0.0),
            primaryColor.withValues(alpha: 0.20),
          ],
          transform: GradientRotation(sweepAngle),
        ).createShader(Rect.fromCircle(center: center, radius: maxR));
      canvas.drawCircle(center, maxR, sweepPaint);

      // Leading precision needle
      final needleEnd = Offset(
        center.dx + math.cos(sweepAngle + math.pi * 0.7) * maxR,
        center.dy + math.sin(sweepAngle + math.pi * 0.7) * maxR,
      );
      canvas.drawLine(
        center,
        needleEnd,
        Paint()
          ..color = primaryColor.withValues(alpha: 0.55)
          ..strokeWidth = 1.1,
      );

      // Outer progress arc showing exact audit completion ratio
      final progressArc = Paint()
        ..color = primaryColor
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round
        ..strokeWidth = 2.0;
      canvas.drawArc(
        Rect.fromCircle(center: center, radius: maxR),
        -math.pi / 2,
        math.max(0.06, progress * 2 * math.pi),
        false,
        progressArc,
      );

      // Orbiting layer verification dots
      for (var n = 0; n < 3; n++) {
        final angle = sweepAngle * (n.isEven ? 1.0 : -0.75) + n * 2.1;
        final r = maxR * (0.42 + n * 0.18);
        final dot = Offset(center.dx + math.cos(angle) * r, center.dy + math.sin(angle) * r);
        canvas.drawCircle(
          dot,
          2.2,
          Paint()..color = primaryColor.withValues(alpha: 0.75),
        );
      }
    } else {
      // Settled refined outer ring + subtle breath pulse
      final pulse = 1.0 + 0.025 * math.sin(phase * 2 * math.pi);
      canvas.drawCircle(
        center,
        maxR * pulse,
        Paint()
          ..color = primaryColor.withValues(alpha: 0.18)
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.0,
      );
      canvas.drawCircle(
        center,
        maxR * 0.78,
        Paint()
          ..color = primaryColor
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.8,
      );

      // Center precision glyph: clean check for safe, exclamation for warning/critical
      final glyphPaint = Paint()
        ..color = primaryColor
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.6
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round;

      if (status == 'safe') {
        final path = Path()
          ..moveTo(center.dx - maxR * 0.24, center.dy + maxR * 0.01)
          ..lineTo(center.dx - maxR * 0.05, center.dy + maxR * 0.20)
          ..lineTo(center.dx + maxR * 0.27, center.dy - maxR * 0.17);
        canvas.drawPath(path, glyphPaint);
      } else {
        canvas.drawLine(
          Offset(center.dx, center.dy - maxR * 0.22),
          Offset(center.dx, center.dy + maxR * 0.08),
          glyphPaint,
        );
        canvas.drawCircle(
          Offset(center.dx, center.dy + maxR * 0.22),
          1.8,
          Paint()..color = primaryColor,
        );
      }
    }
  }

  void _paintLayerSegments(Canvas canvas, Offset center, double radius, Color color) {
    const layers = SecuaZ1.layerCount;
    const gap = 0.07; // radians between segments
    const step = 2 * math.pi / layers;
    final lit = scanning ? (progress * layers).floor().clamp(0, layers) : layers;
    final rect = Rect.fromCircle(center: center, radius: radius);
    for (var i = 0; i < layers; i++) {
      canvas.drawArc(
        rect,
        -math.pi / 2 + i * step + gap / 2,
        step - gap,
        false,
        Paint()
          ..color = color.withValues(alpha: i < lit ? 0.85 : 0.14)
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2.2,
      );
    }
  }

  @override
  bool shouldRepaint(covariant _SecurityRadarPainter oldDelegate) =>
      oldDelegate.phase != phase ||
      oldDelegate.scanning != scanning ||
      oldDelegate.progress != progress ||
      oldDelegate.status != status;
}

/// Bespoke monochrome kinetic sculpture for the ultra-minimal Export Progress overlay.
class ExportKineticArt extends StatefulWidget {
  const ExportKineticArt({
    super.key,
    required this.progress,
    this.size = 96,
  });

  final double progress;
  final double size;

  @override
  State<ExportKineticArt> createState() => _ExportKineticArtState();
}

class _ExportKineticArtState extends State<ExportKineticArt>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 2800),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (DaytoolMotion.reduceMotion(context)) {
      if (_ctrl.isAnimating) _ctrl.stop();
    } else {
      if (!_ctrl.isAnimating) _ctrl.repeat();
    }
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final reduced = DaytoolMotion.reduceMotion(context);
    final safeSize = widget.size.isFinite && widget.size > 0 ? widget.size : 96.0;
    return SizedBox(
      width: safeSize,
      height: safeSize,
      child: AnimatedBuilder(
        animation: _ctrl,
        builder: (_, _) => CustomPaint(
          painter: _ExportKineticArtPainter(
            phase: reduced ? 0.0 : _ctrl.value,
            progress: _safeUnitProgress(widget.progress),
          ),
        ),
      ),
    );
  }
}

class _ExportKineticArtPainter extends CustomPainter {
  const _ExportKineticArtPainter({
    required this.phase,
    required this.progress,
  });

  final double phase;
  final double progress;

  @override
  void paint(Canvas canvas, Size size) {
    final dim = math.min(size.width, size.height);
    if (!dim.isFinite || dim <= 4.0) return;
    final center = Offset(size.width / 2, size.height / 2);
    final outerR = dim * 0.45;
    final innerR = dim * 0.30;
    final tickInnerR = math.max(1.0, outerR - 4);
    final sweepR = math.max(1.0, outerR - 8);
    final theta = phase * 2 * math.pi;

    // Fine precision tick dial (24 film-frame ticks)
    for (var i = 0; i < 24; i++) {
      final a = (i / 24.0) * 2 * math.pi - math.pi / 2;
      final active = (i / 24.0) <= progress;
      final p1 = Offset(center.dx + math.cos(a) * tickInnerR, center.dy + math.sin(a) * tickInnerR);
      final p2 = Offset(center.dx + math.cos(a) * outerR, center.dy + math.sin(a) * outerR);
      canvas.drawLine(
        p1,
        p2,
        Paint()
          ..color = active
              ? DaytoolColors.ink
              : DaytoolColors.borderStrong.withValues(alpha: 0.7)
          ..strokeWidth = active ? 1.5 : 0.9
          ..strokeCap = StrokeCap.round,
      );
    }

    // Outer continuous progress sweep
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: sweepR),
      -math.pi / 2,
      math.max(0.08, progress * 2 * math.pi),
      false,
      Paint()
        ..color = DaytoolColors.ink
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2.0
        ..strokeCap = StrokeCap.round,
    );

    // Counter-rotating kinetic inner arcs
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: innerR),
      theta,
      math.pi * 0.65,
      false,
      Paint()
        ..color = DaytoolColors.ink.withValues(alpha: 0.55)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.4
        ..strokeCap = StrokeCap.round,
    );
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: innerR * 0.68),
      -theta * 1.4,
      math.pi * 0.85,
      false,
      Paint()
        ..color = DaytoolColors.inkSecondary.withValues(alpha: 0.45)
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.2
        ..strokeCap = StrokeCap.round,
    );

    // Breathing geometric core square (rotated 45deg)
    final breath = 1.0 + 0.14 * math.sin(theta * 2);
    final coreSize = dim * 0.095 * breath;
    canvas.save();
    canvas.translate(center.dx, center.dy);
    canvas.rotate(math.pi / 4 + theta * 0.5);
    canvas.drawRRect(
      RRect.fromRectAndRadius(
        Rect.fromCenter(center: Offset.zero, width: coreSize, height: coreSize),
        const Radius.circular(2.2),
      ),
      Paint()..color = DaytoolColors.ink,
    );
    canvas.restore();
  }

  @override
  bool shouldRepaint(covariant _ExportKineticArtPainter oldDelegate) =>
      oldDelegate.phase != phase || oldDelegate.progress != progress;
}

/// Sleek monochrome progress bar with continuous 60fps sheen sweep.
class ExportKineticBar extends StatefulWidget {
  const ExportKineticBar({
    super.key,
    required this.progress,
    this.indeterminate = false,
    this.height = 6,
  });

  final double progress;
  final bool indeterminate;
  final double height;

  @override
  State<ExportKineticBar> createState() => _ExportKineticBarState();
}

class _ExportKineticBarState extends State<ExportKineticBar>
    with SingleTickerProviderStateMixin {
  late final AnimationController _shimmer;

  @override
  void initState() {
    super.initState();
    _shimmer = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 1600),
    );
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (DaytoolMotion.reduceMotion(context)) {
      if (_shimmer.isAnimating) _shimmer.stop();
    } else {
      if (!_shimmer.isAnimating) _shimmer.repeat();
    }
  }

  @override
  void dispose() {
    _shimmer.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final clamped = _safeUnitProgress(widget.progress);
    final reduced = DaytoolMotion.reduceMotion(context);
    final safeHeight =
        widget.height.isFinite && widget.height > 0 ? widget.height : 6.0;

    return ClipRRect(
      borderRadius: BorderRadius.circular(safeHeight),
      child: Container(
        height: safeHeight,
        width: double.infinity,
        color: DaytoolColors.surfaceElevated,
        child: LayoutBuilder(
          builder: (context, constraints) {
            final width =
                constraints.maxWidth.isFinite && constraints.maxWidth > 0
                    ? constraints.maxWidth
                    : 0.0;
            return AnimatedBuilder(
              animation: _shimmer,
              builder: (_, _) {
                final fillFraction = widget.indeterminate ? 0.35 : clamped;
                final fillWidth = (width * fillFraction).clamp(0.0, width);
                final indeterminateLeft = widget.indeterminate && !reduced
                    ? ((_shimmer.value * (width + fillWidth)) - fillWidth)
                    : 0.0;
                final sheenX = (_shimmer.value * (width + 100)) - 100;

                return Stack(
                  children: [
                    Positioned(
                      left: indeterminateLeft,
                      top: 0,
                      bottom: 0,
                      child: AnimatedContainer(
                        duration: (reduced || widget.indeterminate)
                            ? Duration.zero
                            : const Duration(milliseconds: 220),
                        curve: DaytoolMotion.smooth,
                        width: fillWidth,
                        height: safeHeight,
                        decoration: BoxDecoration(
                          color: DaytoolColors.ink,
                          borderRadius: BorderRadius.circular(safeHeight),
                        ),
                      ),
                    ),
                    if (!reduced && !widget.indeterminate && fillWidth > 8)
                      Positioned(
                        left: sheenX.clamp(-80.0, fillWidth),
                        top: 0,
                        bottom: 0,
                        width: 72,
                        child: IgnorePointer(
                          child: Container(
                            decoration: BoxDecoration(
                              gradient: LinearGradient(
                                colors: [
                                  Colors.white.withValues(alpha: 0.0),
                                  Colors.white.withValues(alpha: 0.32),
                                  Colors.white.withValues(alpha: 0.0),
                                ],
                              ),
                            ),
                          ),
                        ),
                      ),
                  ],
                );
              },
            );
          },
        ),
      ),
    );
  }
}
