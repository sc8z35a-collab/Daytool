import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:material_ui/material_ui.dart';

import '../../core/config/app_config.dart';
import '../../core/motion/daytool_motion.dart';
import '../../core/security/secua_z1.dart';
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
            child: SingleChildScrollView(
              padding: const EdgeInsets.symmetric(horizontal: 28, vertical: 32),
              child: Column(
                mainAxisAlignment: MainAxisAlignment.center,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const StaggeredEntrance(
                    index: 0,
                    child: Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        DaytoolBrandMark(size: 38),
                        SizedBox(width: 12),
                        // Shrinks instead of overflowing with large system font sizes
                        Flexible(
                          child: FittedBox(
                            fit: BoxFit.scaleDown,
                            alignment: Alignment.centerLeft,
                            child: Text(
                              'DAYTOOL',
                              style: TextStyle(
                                fontSize: 22,
                                fontWeight: FontWeight.w700,
                                letterSpacing: 2.2,
                                color: DaytoolColors.ink,
                              ),
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(height: 14),
                  const StaggeredEntrance(
                    index: 1,
                    child: Text(
                      '初回のみオンライン認証が必要です。\n認証完了後は完全オフラインで全機能を利用できます。',
                      style: TextStyle(
                        fontSize: 13,
                        height: 1.6,
                        color: DaytoolColors.inkSecondary,
                      ),
                    ),
                  ),
                  const SizedBox(height: 26),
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
                  StaggeredEntrance(
                    index: 2,
                    child: FilledButton.icon(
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
                  ),
                  const SizedBox(height: 22),
                  // Enterprise Security Architecture Assurance Card
                  StaggeredEntrance(
                    index: 3,
                    child: Container(
                      padding: const EdgeInsets.all(13),
                      decoration: BoxDecoration(
                        color: DaytoolColors.surface,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: DaytoolColors.border, width: 0.75),
                      ),
                      child: const Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Icon(
                                Icons.verified_user_outlined,
                                size: 14,
                                color: DaytoolColors.ink,
                              ),
                              SizedBox(width: 6),
                              Flexible(
                                child: Text(
                                  '${SecuaZ1.systemName} セキュリティ（${SecuaZ1.defenseName} ${SecuaZ1.layerCount}層）',
                                  style: TextStyle(
                                    fontSize: 11,
                                    fontWeight: FontWeight.w700,
                                    color: DaytoolColors.ink,
                                  ),
                                ),
                              ),
                            ],
                          ),
                          SizedBox(height: 6),
                          Text(
                            '• ${SecuaZ1.defenseName} ${SecuaZ1.layerCount}層：署名・改ざん・侵入・Root・通信などを起動時と復帰時に検査\n'
                            '• 認証情報は Android Keystore（ハードウェア）の鍵で暗号化し、改ざんを検知\n'
                            '• HTTPS のみで通信し、トークンの盗用を検知すると無効化\n'
                            '• 動画・画像本体はクラウドへ一切送信されません (0 バイト)',
                            style: TextStyle(
                              fontSize: 10.5,
                              height: 1.55,
                              color: DaytoolColors.inkSecondary,
                            ),
                          ),
                        ],
                      ),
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
