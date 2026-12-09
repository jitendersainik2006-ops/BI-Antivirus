# BI Antivirus Enterprise - Proguard / R8 Optimization Rules
-keepattributes *Annotation*
-keepattributes Signature
-keepattributes InnerClasses
-keepattributes EnclosingMethod

# Keep serializable threat models
-keepclassmembers class com.biantivirus.security.model.** { *; }
-keepclassmembers enum com.biantivirus.security.model.** { *; }

# Keep AndroidX Security Crypto primitives
-keepclassmembers class androidx.security.crypto.** { *; }

# Keep BouncyCastle X.509 / PKCS#7 & Dexlib2 DEX bytecode analysis classes
-keep class org.bouncycastle.** { *; }
-dontwarn org.bouncycastle.**
-keep class org.jf.dexlib2.** { *; }
-dontwarn org.jf.dexlib2.**
-dontwarn com.google.common.**
