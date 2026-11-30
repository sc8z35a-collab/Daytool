import 'package:daytool/features/media_concat/domain/export_preset.dart';
import 'package:daytool/features/media_concat/domain/filename_pattern.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('FilenamePatternEditor.parse', () {
    test('splits the default pattern into a literal and two tokens', () {
      final parts = FilenamePatternEditor.parse('DAYTOOL_{date}_{time}');
      expect(parts.map((p) => p.text), ['DAYTOOL', '{date}', '{time}']);
      expect(parts.map((p) => p.isToken), [false, true, true]);
      expect(parts.map((p) => p.labelJa), ['DAYTOOL', '日付', '時刻']);
    });

    test('keeps custom separators inside literals and treats unknown braces as text', () {
      final parts = FilenamePatternEditor.parse('Trip-{date}{foo}__x');
      expect(parts.map((p) => p.text), ['Trip-', '{date}', '{foo}', 'x']);
      expect(parts.map((p) => p.isToken), [false, true, false, false]);
    });

    test('empty and separator-only patterns have no parts', () {
      expect(FilenamePatternEditor.parse(''), isEmpty);
      expect(FilenamePatternEditor.parse('___'), isEmpty);
    });

    test('every token offered in the UI is understood by resolveOutputFilename', () {
      const settings = ExportSettings();
      for (final token in kFilenameTokens) {
        final name = settings.resolveOutputFilename(
          clipCount: 2,
          firstClipName: 'a.mp4',
          now: DateTime(2026, 11, 29, 8, 30, 15),
          overridePattern: 'X_${token.token}',
        );
        expect(name, isNot(contains('{')), reason: token.token);
      }
    });
  });

  group('FilenamePatternEditor.removePartAt', () {
    test('removes a middle token together with one separator', () {
      expect(FilenamePatternEditor.removePartAt('DAYTOOL_{date}_{time}', 1), 'DAYTOOL_{time}');
    });

    test('removes the first part with its following separator', () {
      expect(FilenamePatternEditor.removePartAt('DAYTOOL_{date}_{time}', 0), '{date}_{time}');
    });

    test('removes the last part with its preceding separator', () {
      expect(FilenamePatternEditor.removePartAt('DAYTOOL_{date}_{time}', 2), 'DAYTOOL_{date}');
    });

    test('preserves non-underscore separators exactly', () {
      expect(FilenamePatternEditor.removePartAt('Trip-{date}_{time}', 1), 'Trip-{time}');
      expect(FilenamePatternEditor.removePartAt('Trip-{date}_{time}', 0), '{date}_{time}');
    });

    test('removing the only part yields an empty pattern; bad index is a no-op', () {
      expect(FilenamePatternEditor.removePartAt('{date}', 0), '');
      expect(FilenamePatternEditor.removePartAt('A_B', 5), 'A_B');
      expect(FilenamePatternEditor.removePartAt('A_B', -1), 'A_B');
    });

    test('removeLastPart works like a whole-token backspace', () {
      expect(FilenamePatternEditor.removeLastPart('A_{date}_{fps}'), 'A_{date}');
      expect(FilenamePatternEditor.removeLastPart(''), '');
    });
  });

  group('FilenamePatternEditor.insertToken', () {
    test('appends with a separator when no cursor is given', () {
      final r = FilenamePatternEditor.insertToken('DAYTOOL', '{date}');
      expect(r.pattern, 'DAYTOOL_{date}');
      expect(r.cursor, r.pattern.length);
    });

    test('does not double the separator and handles an empty pattern', () {
      expect(FilenamePatternEditor.insertToken('A_', '{fps}').pattern, 'A_{fps}');
      expect(FilenamePatternEditor.insertToken('', '{fps}').pattern, '{fps}');
    });

    test('inserts at the cursor with separators on both sides', () {
      final r = FilenamePatternEditor.insertToken('AB', '{res}', cursor: 1);
      expect(r.pattern, 'A_{res}_B');
      expect(r.cursor, 'A_{res}'.length);
    });

    test('an out-of-range cursor falls back to appending', () {
      expect(FilenamePatternEditor.insertToken('A', '{res}', cursor: 99).pattern, 'A_{res}');
      expect(FilenamePatternEditor.insertToken('A', '{res}', cursor: -1).pattern, 'A_{res}');
    });
  });

  test('ExportSettings.clampFilenamePattern limits stored patterns', () {
    final long = 'x' * 500;
    expect(ExportSettings.clampFilenamePattern(long).length, ExportSettings.maxFilenamePatternLength);
    final restored = ExportSettings.fromJson({'outputFilenamePattern': long});
    expect(restored.outputFilenamePattern.length, ExportSettings.maxFilenamePatternLength);
  });
}
