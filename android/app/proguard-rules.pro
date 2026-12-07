-keepattributes *Annotation*
-keepclassmembers class * {
    @org.jetbrains.annotations.* <methods>;
}

# gomobile bindings
-keep class go.** { *; }
-keep class com.ligend.core.** { *; }
