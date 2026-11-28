# Keep DAYTOOL Platform Channel classes and Foreground Service
-keep class io.github.sc8z35a.daytool.** { *; }

# Keep FFmpegKit native JNI callbacks
-keep class com.antonkarpenko.ffmpegkit.** { *; }
-dontwarn com.antonkarpenko.ffmpegkit.**

# Keep Google Sign-In / Credential Manager & Play Services classes
-keep class com.google.android.gms.** { *; }
-keep class androidx.credentials.** { *; }
-dontwarn androidx.credentials.**

# Keep Drift / SQLite JNI bindings
-keep class org.sqlite.** { *; }
-keep class eu.simonbinder.sqlite3_flutter_libs.** { *; }
