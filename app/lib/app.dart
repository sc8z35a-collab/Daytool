import 'package:cupertino_ui/cupertino_ui.dart';
import 'package:flutter_localizations/flutter_localizations.dart'
    show GlobalWidgetsLocalizations;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import 'core/theme/daytool_theme.dart';
import 'features/auth/auth_controller.dart';
import 'features/auth/login_screen.dart';
import 'features/device_info/device_info_screen.dart';
import 'features/hub/hub_screen.dart';
import 'features/media_concat/presentation/media_concat_screen.dart';

class DaytoolApp extends ConsumerWidget {
  const DaytoolApp({
    super.key,
    this.mediaConcatBuilder,
    this.deviceInfoBuilder,
  });

  final WidgetBuilder? mediaConcatBuilder;
  final WidgetBuilder? deviceInfoBuilder;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(authControllerProvider);

    return MaterialApp(
      title: 'DAYTOOL',
      debugShowCheckedModeBanner: false,
      theme: DaytoolTheme.build(),
      locale: const Locale('ja', 'JP'),
      supportedLocales: const [Locale('ja', 'JP'), Locale('en', 'US')],
      localizationsDelegates: const [
        GlobalMaterialLocalizations.delegate,
        GlobalWidgetsLocalizations.delegate,
        GlobalCupertinoLocalizations.delegate,
      ],
      home: switch (auth.status) {
        AuthStatus.loading => const Scaffold(
            backgroundColor: DaytoolColors.background,
            body: Center(
              child: SizedBox(
                width: 24,
                height: 24,
                child: CircularProgressIndicator(
                  strokeWidth: 1.8,
                  color: DaytoolColors.ink,
                ),
              ),
            ),
          ),
        AuthStatus.unauthenticated => const LoginScreen(),
        AuthStatus.authenticated => Builder(
            builder: (navContext) => HubScreen(
              onOpenMediaConcat: () {
                Navigator.of(navContext).push(
                  MaterialPageRoute<void>(
                    builder: mediaConcatBuilder ?? (_) => const MediaConcatScreen(),
                  ),
                );
              },
              onOpenDeviceInfo: () {
                Navigator.of(navContext).push(
                  MaterialPageRoute<void>(
                    builder: deviceInfoBuilder ?? (_) => const DeviceInfoScreen(),
                  ),
                );
              },
            ),
          ),
      },
    );
  }
}
