import 'package:material_ui/material_ui.dart';

/// Pure minimalist monochrome white theme for DAYTOOL.
/// Palette: #FFFFFF canvas, #F7F7F7 subtle surface, #111111 primary ink, #E5E5E5 hairlines.
class DaytoolColors {
  const DaytoolColors._();

  static const Color background = Color(0xFFFFFFFF);
  static const Color surface = Color(0xFFF7F7F7);
  static const Color surfaceElevated = Color(0xFFF0F0F0);
  static const Color ink = Color(0xFF111111);
  static const Color inkSecondary = Color(0xFF5C5C5C);
  static const Color inkMuted = Color(0xFF8A8A8A);
  static const Color border = Color(0xFFE5E5E5);
  static const Color borderStrong = Color(0xFFD0D0D0);
  static const Color accent = Color(0xFF111111);
  static const Color danger = Color(0xFFB3261E);
  static const Color warning = Color(0xFF8A5A00);
  static const Color success = Color(0xFF1B5E20);

  /// Bucket PASS 2026 password judge: blue「OK」 and orange「ブロック対象」. Red「危険」 is
  /// [danger] and green「完全OK」 is [success].
  static const Color passStrengthOk = Color(0xFF1565C0);
  static const Color passStrengthBlocked = Color(0xFFE65100);
}

class DaytoolTheme {
  const DaytoolTheme._();

  static const TextStyle monoNumeric = TextStyle(
    fontFamily: 'monospace',
    fontFeatures: [FontFeature.tabularFigures()],
    color: DaytoolColors.ink,
    fontWeight: FontWeight.w500,
  );

  static ThemeData build() {
    const colorScheme = ColorScheme.light(
      primary: DaytoolColors.ink,
      onPrimary: DaytoolColors.background,
      secondary: DaytoolColors.inkSecondary,
      onSecondary: DaytoolColors.background,
      surface: DaytoolColors.background,
      onSurface: DaytoolColors.ink,
      surfaceContainerLow: DaytoolColors.surface,
      surfaceContainer: DaytoolColors.surface,
      surfaceContainerHigh: DaytoolColors.surfaceElevated,
      outline: DaytoolColors.border,
      outlineVariant: DaytoolColors.border,
      error: DaytoolColors.danger,
      onError: DaytoolColors.background,
    );

    return ThemeData(
      useMaterial3: true,
      colorScheme: colorScheme,
      scaffoldBackgroundColor: DaytoolColors.background,
      dividerColor: DaytoolColors.border,
      dividerTheme: const DividerThemeData(
        color: DaytoolColors.border,
        thickness: 0.75,
        space: 1,
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: DaytoolColors.background,
        foregroundColor: DaytoolColors.ink,
        elevation: 0,
        scrolledUnderElevation: 0,
        centerTitle: false,
        titleTextStyle: TextStyle(
          color: DaytoolColors.ink,
          fontSize: 16,
          fontWeight: FontWeight.w600,
          letterSpacing: 0.4,
        ),
        iconTheme: IconThemeData(color: DaytoolColors.ink, size: 20),
        shape: Border(
          bottom: BorderSide(color: DaytoolColors.border, width: 0.75),
        ),
      ),
      cardTheme: CardThemeData(
        color: DaytoolColors.surface,
        elevation: 0,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: const BorderSide(color: DaytoolColors.border, width: 0.75),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: DaytoolColors.ink,
          foregroundColor: DaytoolColors.background,
          elevation: 0,
          minimumSize: const Size(44, 44),
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 11),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(8),
          ),
          textStyle: const TextStyle(
            fontSize: 13,
            fontWeight: FontWeight.w600,
            letterSpacing: 0.2,
          ),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: DaytoolColors.ink,
          side: const BorderSide(color: DaytoolColors.borderStrong, width: 0.8),
          minimumSize: const Size(40, 40),
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(8),
          ),
          textStyle: const TextStyle(
            fontSize: 13,
            fontWeight: FontWeight.w500,
          ),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: DaytoolColors.ink,
          textStyle: const TextStyle(
            fontSize: 13,
            fontWeight: FontWeight.w500,
          ),
        ),
      ),
      iconButtonTheme: IconButtonThemeData(
        style: IconButton.styleFrom(
          foregroundColor: DaytoolColors.ink,
        ),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: DaytoolColors.surface,
        selectedColor: DaytoolColors.ink,
        labelStyle: const TextStyle(
          fontSize: 12,
          color: DaytoolColors.ink,
          fontWeight: FontWeight.w500,
        ),
        secondaryLabelStyle: const TextStyle(
          fontSize: 12,
          color: DaytoolColors.background,
          fontWeight: FontWeight.w500,
        ),
        side: const BorderSide(color: DaytoolColors.border, width: 0.75),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
        showCheckmark: false,
      ),
      sliderTheme: SliderThemeData(
        activeTrackColor: DaytoolColors.ink,
        inactiveTrackColor: DaytoolColors.borderStrong,
        thumbColor: DaytoolColors.ink,
        overlayColor: DaytoolColors.ink.withValues(alpha: 0.08),
        trackHeight: 2.0,
        thumbShape: const RoundSliderThumbShape(enabledThumbRadius: 6),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: DaytoolColors.surface,
        isDense: true,
        contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: const BorderSide(color: DaytoolColors.border, width: 0.75),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: const BorderSide(color: DaytoolColors.border, width: 0.75),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(8),
          borderSide: const BorderSide(color: DaytoolColors.ink, width: 1.0),
        ),
      ),
      bottomSheetTheme: const BottomSheetThemeData(
        backgroundColor: DaytoolColors.background,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.vertical(top: Radius.circular(14)),
          side: BorderSide(color: DaytoolColors.border, width: 0.75),
        ),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: DaytoolColors.background,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: const BorderSide(color: DaytoolColors.border, width: 0.75),
        ),
      ),
      snackBarTheme: const SnackBarThemeData(
        backgroundColor: DaytoolColors.ink,
        contentTextStyle: TextStyle(color: DaytoolColors.background, fontSize: 13),
        behavior: SnackBarBehavior.floating,
      ),
    );
  }
}
