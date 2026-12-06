# Keep OMNI-VOICE spoke classes, JSON serializers, and service components intact under R8.
-keep class com.omnivoice.spoke.** { *; }
-keepclassmembers class com.omnivoice.spoke.** { *; }

-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# kotlinx.serialization
-keepattributes RuntimeVisibleAnnotations,AnnotationDefault
-keepclassmembers class * {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.omnivoice.spoke.**$$serializer { *; }

# Keep OkHttp / Conscrypt / CameraX / ML Kit optional annotations silent
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.bouncycastle.**
-dontwarn org.conscrypt.**
-dontwarn org.openjsse.**
-dontwarn javax.annotation.**
-dontwarn com.google.errorprone.annotations.**
-dontwarn androidx.camera.**
-dontwarn com.google.mlkit.**
-dontwarn org.tensorflow.lite.**
-dontwarn com.google.ai.edge.litert.**

# Keep LiteRT / TFLite JNI interpreter & delegates under R8
-keep class org.tensorflow.lite.** { *; }
-keep class com.google.ai.edge.litert.** { *; }
