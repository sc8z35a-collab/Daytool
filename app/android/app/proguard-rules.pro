# ==============================================================================
# DAYTOOL Android R8 / ProGuard Rules
# ==============================================================================

# 1. DAYTOOL Kotlin Platform Channels, Foreground Service & Native Bridges
-keep class io.github.sc8z35a.daytool.** { *; }
-keep class com.daytool.app.** { *; }
-dontwarn com.daytool.app.**

# 2. Flutter Engine & Plugin JNI Bridges
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.view.** { *; }
-dontwarn com.google.android.play.core.**

# 3. FFmpegKit Full GPL (ffmpeg_kit_flutter_new) Native JNI Callbacks & Sessions
-keep class com.antonkarpenko.** { *; }
-keep class com.arthenica.** { *; }
-keepclassmembers class com.antonkarpenko.ffmpegkit.** {
    native <methods>;
    <fields>;
    <methods>;
}
-dontwarn com.antonkarpenko.**
-dontwarn com.arthenica.**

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
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-keep class kotlin.Metadata { *; }
-keepclassmembers class * {
    native <methods>;
}
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}
-dontwarn kotlinx.coroutines.**
