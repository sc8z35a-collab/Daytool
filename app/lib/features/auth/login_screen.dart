import 'package:material_ui/material_ui.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/config/app_config.dart';
import '../../core/theme/daytool_theme.dart';
import 'auth_controller.dart';

class LoginScreen extends ConsumerWidget {
  const LoginScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final auth = ref.watch(authControllerProvider);

    return Scaffold(
      backgroundColor: DaytoolColors.background,
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 400),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 32),
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(Icons.grid_view_rounded, size: 22, color: DaytoolColors.ink),
                      SizedBox(width: 10),
                      Text(
                        'DAYTOOL',
                        style: TextStyle(
                          fontSize: 22,
                          fontWeight: FontWeight.w700,
                          letterSpacing: 2.0,
                          color: DaytoolColors.ink,
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  const Text(
                    '初回のみオンライン認証が必要です。\n認証完了後は完全オフラインで全機能を利用できます。',
                    style: TextStyle(
                      fontSize: 13,
                      height: 1.6,
                      color: DaytoolColors.inkSecondary,
                    ),
                  ),
                  const SizedBox(height: 28),
                  if (!AppConfig.isBackendConfigured)
                    Container(
                      padding: const EdgeInsets.all(12),
                      margin: const EdgeInsets.only(bottom: 16),
                      decoration: BoxDecoration(
                        color: DaytoolColors.surface,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: DaytoolColors.border),
                      ),
                      child: const Text(
                        '接続先設定が未注入です。\n--dart-define-from-file=env.json を指定してビルドしてください。',
                        style: TextStyle(
                          fontSize: 12,
                          height: 1.5,
                          color: DaytoolColors.inkSecondary,
                        ),
                      ),
                    ),
                  if (auth.errorMessage != null)
                    Container(
                      padding: const EdgeInsets.all(12),
                      margin: const EdgeInsets.only(bottom: 16),
                      decoration: BoxDecoration(
                        color: DaytoolColors.surface,
                        borderRadius: BorderRadius.circular(8),
                        border: Border.all(color: DaytoolColors.danger),
                      ),
                      child: Text(
                        auth.errorMessage!,
                        style: const TextStyle(
                          fontSize: 12,
                          color: DaytoolColors.danger,
                        ),
                      ),
                    ),
                  FilledButton.icon(
                    onPressed: auth.busy
                        ? null
                        : () => ref.read(authControllerProvider.notifier).signInWithGoogle(),
                    icon: auth.busy
                        ? const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(
                              strokeWidth: 2,
                              color: DaytoolColors.background,
                            ),
                          )
                        : const Icon(Icons.login_rounded, size: 18),
                    label: Text(auth.busy ? '認証中...' : 'Google でサインイン'),
                  ),
                  const SizedBox(height: 20),
                  const Text(
                    '動画本体はクラウドへ一切送信されません。\n設定と書き出し履歴のメタデータのみ差分同期します。',
                    style: TextStyle(
                      fontSize: 11,
                      height: 1.5,
                      color: DaytoolColors.inkMuted,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
