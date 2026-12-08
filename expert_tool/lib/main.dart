import 'package:cupertino_ui/cupertino_ui.dart' show GlobalCupertinoLocalizations;
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:material_ui/material_ui.dart';

import 'hub/expert_hub_screen.dart';
import 'theme/expert_theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const ExpertToolApp());
}

/// Expert Tool — Standalone Android specialist utility suite.
/// Zero login, zero lockdown, zero security restrictions: direct tool execution.
class ExpertToolApp extends StatefulWidget {
  const ExpertToolApp({super.key});

  @override
  State<ExpertToolApp> createState() => _ExpertToolAppState();
}

class _ExpertToolAppState extends State<ExpertToolApp> {
  bool _isDark = true;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Expert Tool',
      debugShowCheckedModeBanner: false,
      theme: ExpertTheme.light(),
      darkTheme: ExpertTheme.dark(),
      themeMode: _isDark ? ThemeMode.dark : ThemeMode.light,
      locale: const Locale('ja', 'JP'),
      supportedLocales: const [Locale('ja', 'JP'), Locale('en', 'US')],
      localizationsDelegates: const [
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: ExpertHubScreen(
        isDark: _isDark,
        onToggleTheme: () => setState(() => _isDark = !_isDark),
      ),
    );
  }
}
