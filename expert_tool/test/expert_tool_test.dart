import 'dart:convert';
import 'dart:typed_data';

import 'package:expert_tool/core/codec_hash_engine.dart';
import 'package:expert_tool/core/color_optics_engine.dart';
import 'package:expert_tool/core/electronics_unit_engine.dart';
import 'package:expert_tool/core/hex_bitwise_engine.dart';
import 'package:expert_tool/core/math_matrix_engine.dart';
import 'package:expert_tool/core/structured_diff_engine.dart';
import 'package:expert_tool/core/subnet_engine.dart';
import 'package:expert_tool/core/time_cron_id_engine.dart';
import 'package:expert_tool/main.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';

void main() {
  group('SubnetEngine', () {
    test('calculates IPv4 CIDR, mask, wildcard, hosts, and VLSM split', () {
      final info = SubnetEngine.analyzeIpv4('192.168.10.42/24')!;
      expect(info.network, '192.168.10.0');
      expect(info.broadcast, '192.168.10.255');
      expect(info.mask, '255.255.255.0');
      expect(info.wildcard, '0.0.0.255');
      expect(info.firstHost, '192.168.10.1');
      expect(info.lastHost, '192.168.10.254');
      expect(info.usableHosts, 254);
      expect(info.scopeLabel, 'RFC 1918 Private');

      final slices = SubnetEngine.splitSubnets('192.168.10.0/24', 26);
      expect(slices, hasLength(4));
      expect(slices[0].cidr, '192.168.10.0/26');
      expect(slices[3].cidr, '192.168.10.192/26');
      expect(slices[3].usableHosts, 62);
    });

    test('expands and compresses IPv6 addresses', () {
      final v6 = SubnetEngine.analyzeIpv6('2001:db8::1/64')!;
      expect(v6.expanded, '2001:0db8:0000:0000:0000:0000:0000:0001');
      expect(v6.compressed, '2001:db8::1');
      expect(v6.networkExpanded, '2001:0db8:0000:0000:0000:0000:0000:0000');
    });
  });

  group('HexBitwiseEngine', () {
    test('detects magic bytes, formats hex dump, decodes Endian, and rotates 32-bit', () {
      final pngMagic = Uint8List.fromList([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
      expect(HexBitwiseEngine.detectMagicFileType(pngMagic), 'PNG Image');
      expect(HexBitwiseEngine.formatHexDump(pngMagic), contains('89 50 4E 47'));

      final bytes = HexBitwiseEngine.parseHexBytes('01 02 03 04')!;
      final decoded = HexBitwiseEngine.decodeAtOffset(bytes, 0)!;
      expect(decoded.uint16Le, 0x0201);
      expect(decoded.uint16Be, 0x0102);
      expect(decoded.uint32Be, 0x01020304);
      expect(HexBitwiseEngine.rotateLeft32(0x80000001, 1), 0x00000003);
      expect(HexBitwiseEngine.rotateRight32(0x00000003, 1), 0x80000001);
    });
  });

  group('CodecHashEngine', () {
    test('computes RFC checksums, Base32/64 roundtrip, and JWT decode', () {
      final bytes = Uint8List.fromList(utf8.encode('123456789'));
      final cs = CodecHashEngine.computeChecksums(bytes, hmacKey: 'secret');
      expect(cs.crc32Hex, 'cbf43926');
      expect(cs.adler32Hex, '091e01de');
      expect(cs.sha256Hex, '15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225');
      expect(cs.hmacSha256Hex, isNotNull);

      final b32 = CodecHashEngine.toBase32(Uint8List.fromList(utf8.encode('foobar')));
      expect(b32, 'MZXW6YTBOI======');
      expect(utf8.decode(CodecHashEngine.fromBase32(b32)), 'foobar');

      final jwt = CodecHashEngine.decodeJwt(
        'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig',
      );
      expect(jwt.headerJson, contains('HS256'));
      expect(jwt.payloadJson, contains('123'));
    });
  });

  group('StructuredDiffEngine', () {
    test('formats JSON, queries JSONPath, converts JSON<->CSV, and diffs lines', () {
      const sample = '[{"id":1,"name":"alpha"},{"id":2,"name":"beta"}]';
      expect(StructuredDiffEngine.queryJsonPath(sample, r'$[1].name'), 'beta');
      final csv = StructuredDiffEngine.jsonArrayToCsv(sample);
      expect(csv, 'id,name\n1,alpha\n2,beta');
      expect(StructuredDiffEngine.csvToJsonArray(csv), contains('"alpha"'));

      final diff = StructuredDiffEngine.diffLines('a\nb\nc', 'a\nx\nc\nd');
      expect(diff.added, 2);
      expect(diff.removed, 1);
      expect(diff.unchanged, 2);
    });
  });

  group('MathMatrixEngine', () {
    test('evaluates expressions, statistics, matrix inverse, and linear systems', () {
      expect(MathMatrixEngine.evaluateExpression('2 + 3 * 4^2'), closeTo(50.0, 1e-9));
      expect(MathMatrixEngine.evaluateExpression('sin(90) + 5!', degrees: true), closeTo(121.0, 1e-9));

      final st = MathMatrixEngine.computeStatistics([10, 20, 30, 40, 50]);
      expect(st.mean, closeTo(30.0, 1e-9));
      expect(st.median, closeTo(30.0, 1e-9));

      final a = [
        [2.0, 1.0, -1.0],
        [-3.0, -1.0, 2.0],
        [-2.0, 1.0, 2.0],
      ];
      expect(MathMatrixEngine.determinant(a), closeTo(-1.0, 1e-9));
      final x = MathMatrixEngine.solveLinearSystem(a, [8.0, -11.0, -3.0])!;
      expect(x[0], closeTo(2.0, 1e-6));
      expect(x[1], closeTo(3.0, 1e-6));
      expect(x[2], closeTo(-1.0, 1e-6));
    });
  });

  group('ElectronicsUnitEngine', () {
    test('decodes resistor color codes, RC filter, LED resistor, and unit conversions', () {
      final r = ElectronicsUnitEngine.decodeResistor(
        band1Digit: 1,
        band2Digit: 0,
        multiplier: 100,
        tolerancePercent: 5,
      );
      expect(r.ohms, 1000.0);
      expect(ElectronicsUnitEngine.rcCutoffHz(1000.0, 1e-6), closeTo(159.1549, 0.01));
      final led = ElectronicsUnitEngine.ledResistor(supplyV: 5.0, forwardV: 2.0, currentMa: 20.0);
      expect(led.resistanceOhms, closeTo(150.0, 1e-6));
      expect(ElectronicsUnitEngine.parallelResistance([100, 100]), closeTo(50.0, 1e-6));

      final tempUnits = ElectronicsUnitEngine.unitCategories['温度 (Temperature)']!;
      expect(ElectronicsUnitEngine.convertUnit(100.0, tempUnits[0], tempUnits[2]), closeTo(212.0, 1e-6));
    });
  });

  group('ColorOpticsEngine & TimeCronIdEngine', () {
    test('converts colors, computes WCAG 21:1 black/white contrast, parses Cron, generates IDs', () {
      final white = ColorOpticsEngine.analyzeRgb(255, 255, 255);
      final black = ColorOpticsEngine.analyzeRgb(0, 0, 0);
      expect(ColorOpticsEngine.wcagContrastRatio(white, black), closeTo(21.0, 1e-3));
      expect(white.oklch.l, closeTo(1.0, 1e-3));

      final runs = TimeCronIdEngine.nextCronOccurrences(
        '0 9 * * 1',
        from: DateTime(2026, 12, 7, 8, 0), // Monday
        count: 3,
      );
      expect(runs, hasLength(3));
      expect(runs.first, DateTime(2026, 12, 7, 9, 0));

      expect(TimeCronIdEngine.generateUuidV4(), hasLength(36));
      expect(TimeCronIdEngine.generateUuidV7(), hasLength(36));
      expect(TimeCronIdEngine.generateUlid(), hasLength(26));
      expect(TimeCronIdEngine.generateNanoId(), hasLength(21));
    });
  });

  testWidgets('ExpertToolApp launches directly into 14-tool workbench with zero login or security gates', (tester) async {
    await tester.pumpWidget(const ExpertToolApp());
    await tester.pumpAndSettle();

    expect(find.text('EXPERT TOOL'), findsOneWidget);
    expect(find.text('14 TOOLS'), findsOneWidget);
    expect(find.text('CIDR / サブネット計算機'), findsOneWidget);
    // Zero login / lockdown strings anywhere
    expect(find.textContaining('ロックダウン'), findsNothing);
    expect(find.textContaining('サインイン'), findsNothing);

    await tester.tap(find.byKey(const ValueKey('expert_tool_subnet')));
    await tester.pumpAndSettle();
    expect(find.text('192.168.10.0/24'), findsOneWidget);
  });
}
