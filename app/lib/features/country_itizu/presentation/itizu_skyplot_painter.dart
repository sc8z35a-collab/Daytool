import 'dart:math' as math;

import 'package:material_ui/material_ui.dart';

import '../../../core/theme/daytool_theme.dart';
import '../data/itizu_models.dart';

/// Idea #3 + Idea #1 visual: Monochrome minimalist polar Skyplot Fingerprint Art
/// rendering the live/arrival satellite constellation (L1 / L5 / QZSS) overlaid with
/// the 36-azimuth DEM terrain horizon silhouette.
class ItizuSkyplotArt extends StatelessWidget {
  const ItizuSkyplotArt({
    super.key,
    required this.satellites,
    this.horizonProfileDeg,
    this.size = 160,
  });

  final List<ItizuSatellitePoint> satellites;
  final List<double>? horizonProfileDeg;
  final double size;

  @override
  Widget build(BuildContext context) {
    final safeSize = size.isFinite && size > 0 ? size : 160.0;
    return SizedBox(
      width: safeSize,
      height: safeSize,
      child: CustomPaint(
        painter: _ItizuSkyplotPainter(
          satellites: satellites,
          horizonProfileDeg: horizonProfileDeg,
        ),
      ),
    );
  }
}

class _ItizuSkyplotPainter extends CustomPainter {
  const _ItizuSkyplotPainter({
    required this.satellites,
    required this.horizonProfileDeg,
  });

  final List<ItizuSatellitePoint> satellites;
  final List<double>? horizonProfileDeg;

  @override
  void paint(Canvas canvas, Size size) {
    if (!size.width.isFinite || !size.height.isFinite || size.width <= 0 || size.height <= 0) {
      return;
    }
    final center = Offset(size.width / 2, size.height / 2);
    final radius = math.min(size.width, size.height) * 0.44;
    if (!radius.isFinite || radius <= 1.0) return;

    final ringPaint = Paint()
      ..color = DaytoolColors.borderStrong
      ..style = PaintingStyle.stroke
      ..strokeWidth = 0.8;

    // Elevation rings: 0 deg (horizon), 30 deg, 60 deg
    for (final factor in const [1.0, 2.0 / 3.0, 1.0 / 3.0]) {
      canvas.drawCircle(center, radius * factor, ringPaint);
    }

    // Crosshairs N-S, E-W
    final axisPaint = Paint()
      ..color = DaytoolColors.border
      ..strokeWidth = 0.7;
    canvas.drawLine(
      Offset(center.dx, center.dy - radius),
      Offset(center.dx, center.dy + radius),
      axisPaint,
    );
    canvas.drawLine(
      Offset(center.dx - radius, center.dy),
      Offset(center.dx + radius, center.dy),
      axisPaint,
    );

    // DEM 36-azimuth terrain horizon polygon silhouette (Idea #1)
    final horizon = horizonProfileDeg;
    if (horizon != null && horizon.length == 36) {
      final path = Path();
      for (var i = 0; i < 36; i++) {
        final azRad = (i * 10.0) * math.pi / 180.0;
        final rawH = horizon[i];
        final elClamped = rawH.isFinite ? rawH.clamp(0.0, 85.0) : 0.0;
        final r = radius * (1.0 - elClamped / 90.0);
        final x = center.dx + r * math.sin(azRad);
        final y = center.dy - r * math.cos(azRad);
        if (i == 0) {
          path.moveTo(x, y);
        } else {
          path.lineTo(x, y);
        }
      }
      path.close();
      // Shade blocked mountain terrain outside horizon ring
      final outer = Path()
        ..addOval(Rect.fromCircle(center: center, radius: radius));
      final blocked = Path.combine(PathOperation.difference, outer, path);
      canvas.drawPath(
        blocked,
        Paint()
          ..color = DaytoolColors.ink.withValues(alpha: 0.06)
          ..style = PaintingStyle.fill,
      );
      canvas.drawPath(
        path,
        Paint()
          ..color = DaytoolColors.inkMuted.withValues(alpha: 0.55)
          ..style = PaintingStyle.stroke
          ..strokeWidth = 0.9,
      );
    }

    // Plot tracked satellites: zenith (90 deg) at center, horizon (0 deg) at perimeter
    for (final sat in satellites) {
      if (!sat.azimuthDeg.isFinite || !sat.elevationDeg.isFinite) continue;
      final azRad = sat.azimuthDeg * math.pi / 180.0;
      final r = radius * (1.0 - sat.elevationDeg.clamp(0.0, 90.0) / 90.0);
      final pt = Offset(center.dx + r * math.sin(azRad), center.dy - r * math.cos(azRad));

      if (sat.isQzss) {
        // High-elevation Japanese QZSS (Michibiki): crisp blue diamond
        final d = sat.usedInFix ? 4.2 : 3.0;
        final diamond = Path()
          ..moveTo(pt.dx, pt.dy - d)
          ..lineTo(pt.dx + d, pt.dy)
          ..lineTo(pt.dx, pt.dy + d)
          ..lineTo(pt.dx - d, pt.dy)
          ..close();
        canvas.drawPath(
          diamond,
          Paint()
            ..color = sat.usedInFix ? DaytoolColors.passStrengthOk : DaytoolColors.inkMuted
            ..style = PaintingStyle.fill,
        );
      } else if (sat.isL5) {
        // Dual-frequency L5 / E5a / B2a: concentric ringed ink dot
        canvas.drawCircle(
          pt,
          4.4,
          Paint()
            ..color = DaytoolColors.passStrengthOk.withValues(alpha: sat.usedInFix ? 0.9 : 0.35)
            ..style = PaintingStyle.stroke
            ..strokeWidth = 1.1,
        );
        canvas.drawCircle(
          pt,
          2.1,
          Paint()
            ..color = sat.usedInFix ? DaytoolColors.ink : DaytoolColors.inkMuted
            ..style = PaintingStyle.fill,
        );
      } else {
        // Standard L1 satellite
        canvas.drawCircle(
          pt,
          sat.usedInFix ? 2.4 : 1.7,
          Paint()
            ..color = sat.usedInFix
                ? DaytoolColors.ink
                : DaytoolColors.inkMuted.withValues(alpha: 0.45)
            ..style = PaintingStyle.fill,
        );
      }
    }

    // Minimal cardinal N marker
    final tp = TextPainter(
      text: const TextSpan(
        text: 'N',
        style: TextStyle(
          fontSize: 9,
          fontWeight: FontWeight.w700,
          color: DaytoolColors.inkSecondary,
        ),
      ),
      textDirection: TextDirection.ltr,
    );
    try {
      tp.layout();
      final y = math.max(0.0, center.dy - radius - tp.height - 2);
      tp.paint(canvas, Offset(center.dx - tp.width / 2, y));
    } finally {
      tp.dispose();
    }
  }

  @override
  bool shouldRepaint(covariant _ItizuSkyplotPainter oldDelegate) =>
      oldDelegate.satellites != satellites ||
      oldDelegate.satellites.length != satellites.length ||
      oldDelegate.horizonProfileDeg != horizonProfileDeg;
}
