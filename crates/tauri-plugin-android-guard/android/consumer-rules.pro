# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile
# LTS: the background worker calls into the Rust library through JNI – the class and method
# names must match the exported symbol Java_de_rammeng_lts_androidguard_LtsNative_nativeScan.
-keep class de.rammeng.lts.androidguard.LtsNative { *; }
-keepclasseswithmembernames,includedescriptorclasses class * { native <methods>; }
# Plugin commands are looked up by name via reflection
-keep class de.rammeng.lts.androidguard.** { *; }
