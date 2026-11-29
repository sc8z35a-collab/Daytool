# android-play-forge R8 rules (full mode is the AGP default). Keep this list short: every -keep
# weakens shrinking/obfuscation. Library consumer rules (OkHttp, Play, AndroidX) ship with the AARs.

# Readable stack traces in Play Console (upload mapping.txt per release; never publish it).
-keepattributes SourceFile,LineNumberTable,Signature,InnerClasses,EnclosingMethod,*Annotation*
-renamesourcefileattribute SourceFile

# WebMessageListener / JNI entry points are referenced reflectively by the framework.
-keepclassmembers class * {
    native <methods>;
}

# Strip verbose logging from release builds.
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
