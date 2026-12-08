import 'dart:math' as math;

class ColorSpaces {
  const ColorSpaces({
    required this.r,
    required this.g,
    required this.b,
    required this.hex,
    required this.hsl,
    required this.hsv,
    required this.cmyk,
    required this.xyz,
    required this.lab,
    required this.oklch,
    required this.relativeLuminance,
  });

  final int r;
  final int g;
  final int b;
  final String hex;
  final ({double h, double s, double l}) hsl;
  final ({double h, double s, double v}) hsv;
  final ({double c, double m, double y, double k}) cmyk;
  final ({double x, double y, double z}) xyz;
  final ({double l, double a, double b}) lab;
  final ({double l, double c, double h}) oklch;
  final double relativeLuminance;
}

class ColorOpticsEngine {
  const ColorOpticsEngine._();

  static ({int r, int g, int b})? parseHex(String input) {
    var s = input.trim().replaceFirst('#', '');
    if (s.length == 3) {
      s = '${s[0]}${s[0]}${s[1]}${s[1]}${s[2]}${s[2]}';
    } else if (s.length == 8) {
      s = s.substring(2); // strip ARGB alpha
    }
    if (s.length != 6 || !RegExp(r'^[0-9a-fA-F]{6}$').hasMatch(s)) return null;
    return (
      r: int.parse(s.substring(0, 2), radix: 16),
      g: int.parse(s.substring(2, 4), radix: 16),
      b: int.parse(s.substring(4, 6), radix: 16),
    );
  }

  static ColorSpaces analyzeRgb(int r, int g, int b) {
    final cr = r.clamp(0, 255);
    final cg = g.clamp(0, 255);
    final cb = b.clamp(0, 255);
    final rf = cr / 255.0;
    final gf = cg / 255.0;
    final bf = cb / 255.0;

    final maxC = math.max(rf, math.max(gf, bf));
    final minC = math.min(rf, math.min(gf, bf));
    final delta = maxC - minC;

    // Hue
    var h = 0.0;
    if (delta > 0) {
      if (maxC == rf) {
        h = 60.0 * (((gf - bf) / delta) % 6);
      } else if (maxC == gf) {
        h = 60.0 * (((bf - rf) / delta) + 2);
      } else {
        h = 60.0 * (((rf - gf) / delta) + 4);
      }
      if (h < 0) h += 360.0;
    }

    // HSL
    final lHsl = (maxC + minC) / 2.0;
    final sHsl = delta == 0 ? 0.0 : delta / (1.0 - (2.0 * lHsl - 1.0).abs());

    // HSV
    final vHsv = maxC;
    final sHsv = maxC == 0 ? 0.0 : delta / maxC;

    // CMYK
    final k = 1.0 - maxC;
    final c = k == 1.0 ? 0.0 : (1.0 - rf - k) / (1.0 - k);
    final m = k == 1.0 ? 0.0 : (1.0 - gf - k) / (1.0 - k);
    final y = k == 1.0 ? 0.0 : (1.0 - bf - k) / (1.0 - k);

    // Linear sRGB
    double toLinear(double cVal) =>
        cVal <= 0.04045 ? cVal / 12.92 : math.pow((cVal + 0.055) / 1.055, 2.4).toDouble();
    final lr = toLinear(rf);
    final lg = toLinear(gf);
    final lb = toLinear(bf);

    final relLum = 0.2126 * lr + 0.7152 * lg + 0.0722 * lb;

    // CIE XYZ (D65)
    final x = (lr * 0.4124564 + lg * 0.3575761 + lb * 0.1804375) * 100.0;
    final yXyz = (lr * 0.2126729 + lg * 0.7151522 + lb * 0.0721750) * 100.0;
    final z = (lr * 0.0193339 + lg * 0.1191920 + lb * 0.9503041) * 100.0;

    // CIE Lab (D65)
    double fLab(double t) => t > 0.008856 ? math.pow(t, 1 / 3).toDouble() : (7.787 * t) + 16.0 / 116.0;
    final fx = fLab(x / 95.047);
    final fy = fLab(yXyz / 100.0);
    final fz = fLab(z / 108.883);
    final labL = 116.0 * fy - 16.0;
    final labA = 500.0 * (fx - fy);
    final labB = 200.0 * (fy - fz);

    // OKLCH (Björn Ottosson)
    final lM = 0.4122214708 * lr + 0.5363325363 * lg + 0.0514459929 * lb;
    final mM = 0.2119034982 * lr + 0.6806995451 * lg + 0.1073969566 * lb;
    final sM = 0.0883024619 * lr + 0.2817188376 * lg + 0.6299787005 * lb;
    double cbrt(double v) => v < 0 ? -math.pow(-v, 1 / 3).toDouble() : math.pow(v, 1 / 3).toDouble();
    final l_ = cbrt(lM);
    final m_ = cbrt(mM);
    final s_ = cbrt(sM);
    final okL = 0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_;
    final okA = 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_;
    final okB = 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_;
    final okC = math.sqrt(okA * okA + okB * okB);
    var okH = math.atan2(okB, okA) * 180.0 / math.pi;
    if (okH < 0) okH += 360.0;

    final hex = '#${cr.toRadixString(16).padLeft(2, '0')}'
            '${cg.toRadixString(16).padLeft(2, '0')}'
            '${cb.toRadixString(16).padLeft(2, '0')}'
        .toUpperCase();

    return ColorSpaces(
      r: cr,
      g: cg,
      b: cb,
      hex: hex,
      hsl: (h: h, s: sHsl * 100, l: lHsl * 100),
      hsv: (h: h, s: sHsv * 100, v: vHsv * 100),
      cmyk: (c: c * 100, m: m * 100, y: y * 100, k: k * 100),
      xyz: (x: x, y: yXyz, z: z),
      lab: (l: labL, a: labA, b: labB),
      oklch: (l: okL, c: okC, h: okC < 1e-5 ? 0.0 : okH),
      relativeLuminance: relLum,
    );
  }

  static double wcagContrastRatio(ColorSpaces a, ColorSpaces b) {
    final l1 = math.max(a.relativeLuminance, b.relativeLuminance);
    final l2 = math.min(a.relativeLuminance, b.relativeLuminance);
    return (l1 + 0.05) / (l2 + 0.05);
  }

  static ({int r, int g, int b}) hslToRgb(double hDeg, double sPct, double lPct) {
    final h = ((hDeg % 360) + 360) % 360;
    final s = (sPct / 100.0).clamp(0.0, 1.0);
    final l = (lPct / 100.0).clamp(0.0, 1.0);
    final c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    final x = c * (1.0 - ((h / 60.0) % 2 - 1.0).abs());
    final m = l - c / 2.0;
    late double r1, g1, b1;
    if (h < 60) {
      r1 = c; g1 = x; b1 = 0;
    } else if (h < 120) {
      r1 = x; g1 = c; b1 = 0;
    } else if (h < 180) {
      r1 = 0; g1 = c; b1 = x;
    } else if (h < 240) {
      r1 = 0; g1 = x; b1 = c;
    } else if (h < 300) {
      r1 = x; g1 = 0; b1 = c;
    } else {
      r1 = c; g1 = 0; b1 = x;
    }
    return (
      r: ((r1 + m) * 255).round().clamp(0, 255),
      g: ((g1 + m) * 255).round().clamp(0, 255),
      b: ((b1 + m) * 255).round().clamp(0, 255),
    );
  }

  static List<ColorSpaces> harmonyOffsets(ColorSpaces base, List<double> hueOffsets) {
    return hueOffsets.map((deg) {
      final rgb = hslToRgb(base.hsl.h + deg, base.hsl.s, base.hsl.l);
      return analyzeRgb(rgb.r, rgb.g, rgb.b);
    }).toList(growable: false);
  }
}
