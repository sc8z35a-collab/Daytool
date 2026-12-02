import 'package:daytool/features/simbench/data/simbench_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('SimBenchQualityTier 4-tier settings', () {
    test('exposes 24Hz Ultra, 30Hz High, 60Hz Balanced, and 120Hz Fluid in order', () {
      expect(SimBenchQualityTier.values.length, 4);
      expect(SimBenchQualityTier.cinemaUltra24.targetFps, 24);
      expect(SimBenchQualityTier.studioHigh30.targetFps, 30);
      expect(SimBenchQualityTier.balanced60.targetFps, 60);
      expect(SimBenchQualityTier.fluid120.targetFps, 120);

      // Visual quality strictly descends from 24Hz -> 30Hz -> 60Hz -> 120Hz
      expect(
        SimBenchQualityTier.cinemaUltra24.maxParticles,
        greaterThan(SimBenchQualityTier.studioHigh30.maxParticles),
      );
      expect(
        SimBenchQualityTier.studioHigh30.maxParticles,
        greaterThan(SimBenchQualityTier.balanced60.maxParticles),
      );
      expect(
        SimBenchQualityTier.balanced60.maxParticles,
        greaterThan(SimBenchQualityTier.fluid120.maxParticles),
      );
      expect(SimBenchQualityTier.cinemaUltra24.rcCascades, 6);
      expect(SimBenchQualityTier.fluid120.rcCascades, 0);
    });

    test('fromId falls back safely to balanced60', () {
      expect(SimBenchQualityTier.fromId('cinema_ultra_24'), SimBenchQualityTier.cinemaUltra24);
      expect(SimBenchQualityTier.fromId('fluid_120'), SimBenchQualityTier.fluid120);
      expect(SimBenchQualityTier.fromId('unknown_tier'), SimBenchQualityTier.balanced60);
    });
  });

  group('SimBench 30 built-in commercial presets', () {
    test('contains 30 unique presets split evenly across 5 categories', () {
      expect(kSimBenchBuiltinPresets.length, 30);
      final ids = kSimBenchBuiltinPresets.map((p) => p.id).toSet();
      expect(ids.length, 30);

      for (final cat in ['mechanics', 'fluid', 'optics', 'coupled', 'stem']) {
        final count = kSimBenchBuiltinPresets.where((p) => p.category == cat).length;
        expect(count, 6, reason: 'category $cat must have 6 presets');
      }
      expect(ids.contains('cpl_solar_steam_turbine'), isTrue);
      expect(ids.contains('cpl_melting_ice_lens'), isTrue);
    });
  });
}
