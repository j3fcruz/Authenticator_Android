# ---------------------------------------------------------------------------------------------------------------------
# R8 configuration for PatronHubDevs Authenticator (release). UNVERIFIED: no R8 run has been possible in the authoring environment.
# After the first release build, run the instrumented suite against the MINIFIED build (see BUILD_STATUS.md) before shipping.
# ---------------------------------------------------------------------------------------------------------------------

# 1. Strip all android.util.Log calls (the sources contain none; tools/manifest-audit forbids them).
-assumenosideeffects class android.util.Log {
    public static *** v(...);
    public static *** d(...);
    public static *** i(...);
    public static *** w(...);
    public static *** e(...);
}

# 2. Crypto. Only the Bouncy Castle LIGHTWEIGHT API is used (Argon2BytesGenerator, SCrypt): no JCA provider registration, no reflection, so R8 may
#    shrink it. The JDK/JCA AES-GCM and HMAC are platform classes. Bouncy Castle's jar references optional JDK packages that do not exist on Android:
-dontwarn javax.naming.**
-dontwarn org.bouncycastle.jsse.**
-dontwarn org.bouncycastle.est.**

# 3. Room creates the generated *_Impl via reflection; room-runtime ships consumer rules, this is belt and braces.
-keep class * extends androidx.room.RoomDatabase { <init>(); }

# 4. Stack traces stay mappable (mapping.txt is kept with the release, never shipped); no data is logged anywhere.
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
