import 'dart:math' as math;

class ResistorBandColor {
  const ResistorBandColor({
    required this.nameJa,
    required this.digit,
    required this.multiplier,
    this.tolerancePercent,
    required this.argb,
  });

  final String nameJa;
  final int? digit;
  final double? multiplier;
  final double? tolerancePercent;
  final int argb;
}

class ResistorDecodeResult {
  const ResistorDecodeResult({
    required this.ohms,
    required this.tolerancePercent,
    required this.formatted,
    required this.minOhms,
    required this.maxOhms,
  });

  final double ohms;
  final double tolerancePercent;
  final String formatted;
  final double minOhms;
  final double maxOhms;
}

class UnitDef {
  const UnitDef({
    required this.symbol,
    required this.labelJa,
    required this.toBase,
    required this.fromBase,
  });

  final String symbol;
  final String labelJa;
  final double Function(double) toBase;
  final double Function(double) fromBase;

  factory UnitDef.linear(String symbol, String labelJa, double factorToBase) {
    return UnitDef(
      symbol: symbol,
      labelJa: labelJa,
      toBase: (v) => v * factorToBase,
      fromBase: (v) => v / factorToBase,
    );
  }
}

class ElectronicsUnitEngine {
  const ElectronicsUnitEngine._();

  static const List<ResistorBandColor> resistorColors = [
    ResistorBandColor(nameJa: '黒 (0)', digit: 0, multiplier: 1, argb: 0xFF18181B),
    ResistorBandColor(nameJa: '茶 (1)', digit: 1, multiplier: 10, tolerancePercent: 1.0, argb: 0xFF7C3F19),
    ResistorBandColor(nameJa: '赤 (2)', digit: 2, multiplier: 100, tolerancePercent: 2.0, argb: 0xFFDC2626),
    ResistorBandColor(nameJa: '橙 (3)', digit: 3, multiplier: 1e3, argb: 0xFFF97316),
    ResistorBandColor(nameJa: '黄 (4)', digit: 4, multiplier: 1e4, argb: 0xFFEAB308),
    ResistorBandColor(nameJa: '緑 (5)', digit: 5, multiplier: 1e5, tolerancePercent: 0.5, argb: 0xFF16A34A),
    ResistorBandColor(nameJa: '青 (6)', digit: 6, multiplier: 1e6, tolerancePercent: 0.25, argb: 0xFF2563EB),
    ResistorBandColor(nameJa: '紫 (7)', digit: 7, multiplier: 1e7, tolerancePercent: 0.1, argb: 0xFF9333EA),
    ResistorBandColor(nameJa: '灰 (8)', digit: 8, multiplier: 1e8, tolerancePercent: 0.05, argb: 0xFF6B7280),
    ResistorBandColor(nameJa: '白 (9)', digit: 9, multiplier: 1e9, argb: 0xFFF8FAFC),
    ResistorBandColor(nameJa: '金 (×0.1 / ±5%)', digit: null, multiplier: 0.1, tolerancePercent: 5.0, argb: 0xFFD4AF37),
    ResistorBandColor(nameJa: '銀 (×0.01 / ±10%)', digit: null, multiplier: 0.01, tolerancePercent: 10.0, argb: 0xFFC0C0C0),
  ];

  static ResistorDecodeResult decodeResistor({
    required int band1Digit,
    required int band2Digit,
    int? band3Digit,
    required double multiplier,
    required double tolerancePercent,
  }) {
    final sig = band3Digit != null
        ? (band1Digit * 100 + band2Digit * 10 + band3Digit)
        : (band1Digit * 10 + band2Digit);
    final ohms = sig * multiplier;
    return ResistorDecodeResult(
      ohms: ohms,
      tolerancePercent: tolerancePercent,
      formatted: '${formatSi(ohms, 'Ω')} ±$tolerancePercent%',
      minOhms: ohms * (1.0 - tolerancePercent / 100.0),
      maxOhms: ohms * (1.0 + tolerancePercent / 100.0),
    );
  }

  static String formatSi(double value, String unit) {
    final abs = value.abs();
    if (abs == 0) return '0 $unit';
    if (abs >= 1e9) return '${(value / 1e9).toStringAsPrecision(4)} G$unit';
    if (abs >= 1e6) return '${(value / 1e6).toStringAsPrecision(4)} M$unit';
    if (abs >= 1e3) return '${(value / 1e3).toStringAsPrecision(4)} k$unit';
    if (abs >= 1) return '${value.toStringAsPrecision(4)} $unit';
    if (abs >= 1e-3) return '${(value * 1e3).toStringAsPrecision(4)} m$unit';
    if (abs >= 1e-6) return '${(value * 1e6).toStringAsPrecision(4)} µ$unit';
    if (abs >= 1e-9) return '${(value * 1e9).toStringAsPrecision(4)} n$unit';
    return '${(value * 1e12).toStringAsPrecision(4)} p$unit';
  }

  /// RC cutoff frequency fc = 1 / (2 * pi * R * C)
  static double rcCutoffHz(double resistanceOhms, double capacitanceFarads) {
    if (resistanceOhms <= 0 || capacitanceFarads <= 0) return 0;
    return 1.0 / (2.0 * math.pi * resistanceOhms * capacitanceFarads);
  }

  /// LED series resistor R = (Vs - Vf) / If
  static ({double resistanceOhms, double resistorPowerW}) ledResistor({
    required double supplyV,
    required double forwardV,
    required double currentMa,
  }) {
    final drop = (supplyV - forwardV).clamp(0.0, double.infinity);
    final iAmp = currentMa / 1000.0;
    if (iAmp <= 0) return (resistanceOhms: 0.0, resistorPowerW: 0.0);
    return (
      resistanceOhms: drop / iAmp,
      resistorPowerW: drop * iAmp,
    );
  }

  /// Parallel resistance 1 / sum(1/Ri)
  static double parallelResistance(List<double> resistorsOhms) {
    final positive = resistorsOhms.where((r) => r > 0).toList();
    if (positive.isEmpty) return 0;
    final invSum = positive.fold<double>(0.0, (acc, r) => acc + 1.0 / r);
    return 1.0 / invSum;
  }

  static double powerRatioToDb(double ratio) =>
      ratio <= 0 ? double.negativeInfinity : 10.0 * (math.log(ratio) / math.ln10);

  static double voltageRatioToDb(double ratio) =>
      ratio <= 0 ? double.negativeInfinity : 20.0 * (math.log(ratio) / math.ln10);

  static double dbToPowerRatio(double db) => math.pow(10.0, db / 10.0).toDouble();

  static double dbToVoltageRatio(double db) => math.pow(10.0, db / 20.0).toDouble();

  static final Map<String, List<UnitDef>> unitCategories = {
    '長さ (Length)': [
      UnitDef.linear('m', 'メートル', 1.0),
      UnitDef.linear('mm', 'ミリメートル', 1e-3),
      UnitDef.linear('µm', 'マイクロメートル', 1e-6),
      UnitDef.linear('nm', 'ナノメートル', 1e-9),
      UnitDef.linear('km', 'キロメートル', 1e3),
      UnitDef.linear('in', 'インチ', 0.0254),
      UnitDef.linear('ft', 'フィート', 0.3048),
      UnitDef.linear('mi', 'マイル', 1609.344),
      UnitDef.linear('nmi', '海里', 1852.0),
    ],
    '温度 (Temperature)': [
      UnitDef(symbol: '°C', labelJa: '摂氏 (Celsius)', toBase: (v) => v + 273.15, fromBase: (k) => k - 273.15),
      UnitDef(symbol: 'K', labelJa: 'ケルビン (Kelvin)', toBase: (v) => v, fromBase: (k) => k),
      UnitDef(symbol: '°F', labelJa: '華氏 (Fahrenheit)', toBase: (v) => (v - 32) * 5 / 9 + 273.15, fromBase: (k) => (k - 273.15) * 9 / 5 + 32),
    ],
    '圧力 (Pressure)': [
      UnitDef.linear('Pa', 'パスカル', 1.0),
      UnitDef.linear('hPa', 'ヘクトパスカル / mbar', 100.0),
      UnitDef.linear('kPa', 'キロパスカル', 1000.0),
      UnitDef.linear('MPa', 'メガパスカル', 1e6),
      UnitDef.linear('bar', 'バール', 1e5),
      UnitDef.linear('atm', '標準気圧', 101325.0),
      UnitDef.linear('psi', 'PSI', 6894.757293),
      UnitDef.linear('mmHg', 'Torr / mmHg', 133.322368),
    ],
    'データ容量 (Data SI / IEC)': [
      UnitDef.linear('B', 'Byte', 1.0),
      UnitDef.linear('bit', 'bit', 0.125),
      UnitDef.linear('KB', 'Kilobyte (10³)', 1e3),
      UnitDef.linear('KiB', 'Kibibyte (2¹⁰)', 1024.0),
      UnitDef.linear('MB', 'Megabyte (10⁶)', 1e6),
      UnitDef.linear('MiB', 'Mebibyte (2²⁰)', 1048576.0),
      UnitDef.linear('GB', 'Gigabyte (10⁹)', 1e9),
      UnitDef.linear('GiB', 'Gibibyte (2³⁰)', 1073741824.0),
      UnitDef.linear('TB', 'Terabyte (10¹²)', 1e12),
      UnitDef.linear('TiB', 'Tebibyte (2⁴⁰)', 1099511627776.0),
    ],
    'エネルギー (Energy)': [
      UnitDef.linear('J', 'ジュール', 1.0),
      UnitDef.linear('kJ', 'キロジュール', 1e3),
      UnitDef.linear('Wh', 'ワット時', 3600.0),
      UnitDef.linear('kWh', 'キロワット時', 3.6e6),
      UnitDef.linear('cal', 'カロリー', 4.184),
      UnitDef.linear('kcal', 'キロカロリー', 4184.0),
      UnitDef.linear('eV', '電子ボルト', 1.602176634e-19),
    ],
    '角度 (Angle)': [
      UnitDef.linear('deg', '度 (°)', 1.0),
      UnitDef.linear('rad', 'ラジアン (rad)', 180.0 / math.pi),
      UnitDef.linear('grad', 'グラード (gon)', 0.9),
      UnitDef.linear('arcmin', '分 (′)', 1.0 / 60.0),
      UnitDef.linear('arcsec', '秒 (″)', 1.0 / 3600.0),
      UnitDef.linear('turn', '回転 (turn)', 360.0),
    ],
    '速度 (Speed)': [
      UnitDef.linear('m/s', 'メートル毎秒', 1.0),
      UnitDef.linear('km/h', 'キロメートル毎時', 1.0 / 3.6),
      UnitDef.linear('mph', 'マイル毎時', 0.44704),
      UnitDef.linear('kt', 'ノット', 1852.0 / 3600.0),
      UnitDef.linear('Mach', 'マッハ (海面20°C)', 343.0),
    ],
  };

  static double convertUnit(double value, UnitDef from, UnitDef to) {
    return to.fromBase(from.toBase(value));
  }
}
