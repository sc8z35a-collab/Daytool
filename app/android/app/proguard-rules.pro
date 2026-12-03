# ==============================================================================
# DAYTOOL Android R8 / ProGuard Rules
# ==============================================================================

# Preserve file names & line numbers so on-device crash reports are actionable
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,Exceptions,SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# 1. DAYTOOL entry points only. Everything else in io.github.sc8z35a.daytool (Secua Z1 /
#    TEPPEKI SecurityEngine, Bucket PASS 2026 internals...) is shrunk and obfuscated by R8.
#    Manifest components are also kept by the AAPT-generated rules; they are listed here so
#    the intent is explicit.
-keep class io.github.sc8z35a.daytool.DaytoolApplication { *; }
-keep class io.github.sc8z35a.daytool.MainActivity { *; }
-keep class io.github.sc8z35a.daytool.service.** { *; }
-keep class io.github.sc8z35a.daytool.plugin.PluginFileProvider { *; }
-keep class io.github.sc8z35a.daytool.pass.PassEncryptedCapsuleProvider { *; }
# JNI boundary of libpass_core.so: the class and native method names are part of the
# exported symbol names (Java_io_github_sc8z35a_daytool_pass_jni_PassNativeBridge_*).
-keep class io.github.sc8z35a.daytool.pass.jni.PassNativeBridge {
    native <methods>;
}
# Rocin'Time v1.0 Foreground Service & librocintime_core.so JNI boundary
-keep class io.github.sc8z35a.daytool.rocintime.RocinTimeForegroundService { *; }
-keep class io.github.sc8z35a.daytool.rocintime.jni.RocinTimeNativeBridge {
    native <methods>;
}
# DAYTOOL Radio (:radio_engine MediaSessionService, UIDT JobService, AIDL & libradio_core.so JNI)
-keep class io.github.sc8z35a.daytool.radio.RadioMediaService { *; }
-keep class io.github.sc8z35a.daytool.radio.RadioPackTransferService { *; }
-keep class io.github.sc8z35a.daytool.radio.IRadioEngineService { *; }
-keep class io.github.sc8z35a.daytool.radio.IRadioEngineService$** { *; }
-keep class io.github.sc8z35a.daytool.radio.IRadioEngineCallback { *; }
-keep class io.github.sc8z35a.daytool.radio.IRadioEngineCallback$** { *; }
-keep class io.github.sc8z35a.daytool.radio.jni.RadioNativeBridge {
    native <methods>;
}
# Secua Z2 L13 2-tier isolated media worker services
-keep class io.github.sc8z35a.daytool.media.MediaIsolatedWorkerService { *; }
-keep class io.github.sc8z35a.daytool.media.MediaHwWorkerService { *; }
# Cash Drive APP v1.0 (:cash_drive isolated runner, main broker & zero-privilege isolatedProcess quarantine)
-keep class io.github.sc8z35a.daytool.cashdrive.CashDriveRunnerActivity { *; }
-keep class io.github.sc8z35a.daytool.cashdrive.CashDriveBrokerService { *; }
-keep class io.github.sc8z35a.daytool.cashdrive.CashDriveQuarantineService { *; }
# SS Mangan (:ss_mangan isolated ephemeral browser, main broker, isolatedProcess quarantine & libmangan_core.so JNI)
-keep class io.github.sc8z35a.daytool.mangan.SsManganActivity { *; }
-keep class io.github.sc8z35a.daytool.mangan.SsManganBrokerService { *; }
-keep class io.github.sc8z35a.daytool.mangan.SsManganQuarantineService { *; }
-keep class io.github.sc8z35a.daytool.mangan.SsManganNativeBridge {
    native <methods>;
}
# SimBench v1.0 (:sim_worker isolated physics runner, main broker, quarantine, export FGS & libsimbench_core.so JNI)
-keep class io.github.sc8z35a.daytool.simbench.SimBenchActivity { *; }
-keep class io.github.sc8z35a.daytool.simbench.SimBenchBrokerService { *; }
-keep class io.github.sc8z35a.daytool.simbench.SimQuarantineService { *; }
-keep class io.github.sc8z35a.daytool.simbench.SimExportForegroundService { *; }
-keep class io.github.sc8z35a.daytool.simbench.SimNativeBridge {
    native <methods>;
}
-dontwarn androidx.webkit.**
-keep class com.daytool.app.** { *; }
-dontwarn com.daytool.app.**

# 2. Flutter Engine & Plugin JNI Bridges
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.view.** { *; }
-dontwarn com.google.android.play.core.**

# 3. FFmpegKit Full GPL (ffmpeg_kit_flutter_new) Native JNI Callbacks, Sessions & SmartException
-keep class com.antonkarpenko.** { *; }
-keep class com.antonkarpenko.ffmpegkit.** { *; }
-keep class com.arthenica.** { *; }
-keep class com.arthenica.smartexception.** { *; }
-keepclassmembers class com.antonkarpenko.ffmpegkit.** {
    native <methods>;
    <fields>;
    <methods>;
    <init>(...);
}
-keepclassmembers class com.arthenica.** {
    native <methods>;
    <fields>;
    <methods>;
}
-dontwarn com.antonkarpenko.**
-dontwarn com.arthenica.**
-dontwarn com.arthenica.smartexception.**

# 4. Google Sign-In v7 (Android Credential Manager, Google Identity & Play Services Auth)
-keep class io.flutter.plugins.googlesignin.** { *; }
-keep class com.google.android.gms.auth.** { *; }
-keep class com.google.android.gms.common.** { *; }
-keep class com.google.android.gms.** { *; }
-keep class com.google.android.libraries.identity.googleid.** { *; }
-keep class androidx.credentials.** { *; }
-dontwarn androidx.credentials.**
-dontwarn com.google.android.libraries.identity.googleid.**

# 5. Flutter Secure Storage v11 (Android Keystore & Ciphers)
-keep class com.it_nomads.fluttersecurestorage.** { *; }
-keep class androidx.security.crypto.** { *; }
-dontwarn androidx.security.crypto.**

# 6. Drift / SQLite3 / Dart JNI Native Bindings
-keep class org.sqlite.** { *; }
-keep class eu.simonbinder.sqlite3_flutter_libs.** { *; }
-keep class com.github.dart_lang.jni_flutter.** { *; }
-keep class com.github.dart_lang.jni.** { *; }
-dontwarn org.sqlite.**
-dontwarn eu.simonbinder.sqlite3_flutter_libs.**
-dontwarn com.github.dart_lang.jni.**

# 7. Keep Kotlin Metadata, Coroutines & Native Methods invoked via JNI
-keep class kotlin.Metadata { *; }
-keepclassmembers class * {
    native <methods>;
}
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}
-dontwarn kotlinx.coroutines.**

# 8. Jetpack Media3 (encrypted in-memory playback in PASS) ships its own consumer rules.
-dontwarn androidx.media3.**

# 8b. Country Itizu: Foreground Service, Boot Receiver, GeographicLib (MIT) & MapLibre Native (BSD-3)
-keep class io.github.sc8z35a.daytool.itizu.ItizuLocationForegroundService { *; }
-keep class io.github.sc8z35a.daytool.itizu.ItizuBootReceiver { *; }
-keep class net.sf.geographiclib.** { *; }
-keep class org.maplibre.** { *; }
-dontwarn org.maplibre.**

# 9. Strip debug/verbose Log calls in release builds (OWASP MASVS-L2 anti-leakage)
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
