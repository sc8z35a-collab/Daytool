import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

class ExpertColors {
  const ExpertColors._();

  // Dark precision workbench palette
  static const darkBg = Color(0xFF0D1117);
  static const darkSurface = Color(0xFF161B22);
  static const darkCard = Color(0xFF1C232D);
  static const darkBorder = Color(0xFF2D3643);
  static const darkInk = Color(0xFFE6EDF3);
  static const darkMuted = Color(0xFF8B949E);
  static const accentCyan = Color(0xFF22D3EE);
  static const accentAmber = Color(0xFFF59E0B);
  static const accentEmerald = Color(0xFF10B981);
  static const accentRose = Color(0xFFF43F5E);
  static const accentViolet = Color(0xFFA78BFA);

  // Light daylight field-engineer palette
  static const lightBg = Color(0xFFF6F8FA);
  static const lightSurface = Color(0xFFFFFFFF);
  static const lightBorder = Color(0xFFD0D7DE);
  static const lightInk = Color(0xFF1F2328);
  static const lightMuted = Color(0xFF656D76);
  static const lightAccent = Color(0xFF0284C7);
}

class ExpertTheme {
  const ExpertTheme._();

  static const TextStyle mono = TextStyle(
    fontFamily: 'monospace',
    fontFeatures: [FontFeature.tabularFigures()],
  );

  static ThemeData dark() {
    final scheme = ColorScheme.dark(
      primary: ExpertColors.accentCyan,
      secondary: ExpertColors.accentAmber,
      surface: ExpertColors.darkSurface,
      error: ExpertColors.accentRose,
      onPrimary: const Color(0xFF081018),
      onSurface: ExpertColors.darkInk,
    );
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.dark,
      colorScheme: scheme,
      scaffoldBackgroundColor: ExpertColors.darkBg,
      appBarTheme: const AppBarTheme(
        backgroundColor: ExpertColors.darkSurface,
        foregroundColor: ExpertColors.darkInk,
        elevation: 0,
        scrolledUnderElevation: 0,
        surfaceTintColor: Colors.transparent,
      ),
      cardTheme: CardThemeData(
        color: ExpertColors.darkCard,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: const BorderSide(color: ExpertColors.darkBorder, width: 1),
        ),
        margin: EdgeInsets.zero,
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: ExpertColors.darkBg,
        contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: ExpertColors.darkBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: ExpertColors.darkBorder),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: ExpertColors.accentCyan, width: 1.5),
        ),
      ),
      dividerColor: ExpertColors.darkBorder,
    );
  }

  static ThemeData light() {
    final scheme = ColorScheme.light(
      primary: ExpertColors.lightAccent,
      secondary: const Color(0xFFD97706),
      surface: ExpertColors.lightSurface,
      error: const Color(0xFFDC2626),
      onPrimary: Colors.white,
      onSurface: ExpertColors.lightInk,
    );
    return ThemeData(
      useMaterial3: true,
      brightness: Brightness.light,
      colorScheme: scheme,
      scaffoldBackgroundColor: ExpertColors.lightBg,
      appBarTheme: const AppBarTheme(
        backgroundColor: ExpertColors.lightSurface,
        foregroundColor: ExpertColors.lightInk,
        elevation: 0,
        scrolledUnderElevation: 0,
        surfaceTintColor: Colors.transparent,
      ),
      cardTheme: CardThemeData(
        color: ExpertColors.lightSurface,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
          side: const BorderSide(color: ExpertColors.lightBorder, width: 1),
        ),
        margin: EdgeInsets.zero,
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: ExpertColors.lightBg,
        contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: ExpertColors.lightBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: ExpertColors.lightBorder),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: ExpertColors.lightAccent, width: 1.5),
        ),
      ),
      dividerColor: ExpertColors.lightBorder,
    );
  }
}

void copyWithToast(BuildContext context, String text, {String label = 'コピーしました'}) {
  Clipboard.setData(ClipboardData(text: text));
  final messenger = ScaffoldMessenger.maybeOf(context);
  messenger?.hideCurrentSnackBar();
  messenger?.showSnackBar(
    SnackBar(
      content: Text(label),
      duration: const Duration(milliseconds: 1400),
      behavior: SnackBarBehavior.floating,
    ),
  );
}

class SectionCard extends StatelessWidget {
  const SectionCard({
    super.key,
    required this.title,
    required this.child,
    this.trailing,
    this.padding = const EdgeInsets.all(14),
  });

  final String title;
  final Widget child;
  final Widget? trailing;
  final EdgeInsetsGeometry padding;

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Card(
      child: Padding(
        padding: padding,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    title,
                    style: TextStyle(
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                      letterSpacing: 0.6,
                      color: cs.primary,
                    ),
                  ),
                ),
                ?trailing,
              ],
            ),
            const SizedBox(height: 10),
            child,
          ],
        ),
      ),
    );
  }
}

class KeyValueRow extends StatelessWidget {
  const KeyValueRow({
    super.key,
    required this.label,
    required this.value,
    this.monospace = true,
    this.copyable = true,
  });

  final String label;
  final String value;
  final bool monospace;
  final bool copyable;

  @override
  Widget build(BuildContext context) {
    final muted = Theme.of(context).colorScheme.onSurface.withValues(alpha: 0.65);
    return InkWell(
      onTap: copyable && value.isNotEmpty
          ? () => copyWithToast(context, value, label: '$label をコピーしました')
          : null,
      borderRadius: BorderRadius.circular(6),
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 5, horizontal: 4),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            SizedBox(
              width: 132,
              child: Text(
                label,
                style: TextStyle(fontSize: 12, color: muted),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: SelectableText(
                value,
                style: (monospace ? ExpertTheme.mono : const TextStyle()).copyWith(
                  fontSize: 12.5,
                  fontWeight: FontWeight.w500,
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
