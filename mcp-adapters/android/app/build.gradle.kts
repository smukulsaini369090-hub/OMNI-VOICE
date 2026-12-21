import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.serialization")
}

fun computeSemVerCode(verName: String): Int {
    val clean = verName.trim().trimStart('v', 'V').substringBefore('-')
    val parts = clean.split('.').mapNotNull { it.toIntOrNull() }
    val major = parts.getOrElse(0) { 2 }.coerceIn(0, 99)
    val minor = parts.getOrElse(1) { 7 }.coerceIn(0, 99)
    val patch = parts.getOrElse(2) { 0 }.coerceIn(0, 99)
    return (major * 10_000) + (minor * 100) + patch
}

val omniVersionName: String = (
    (project.findProperty("OMNI_VERSION_NAME") as? String)
        ?: System.getenv("OMNI_VERSION_NAME")
    )
    ?.trim()
    ?.trimStart('v', 'V')
    ?.takeIf { it.isNotEmpty() }
    ?: "2.12.0"

val omniVersionCode: Int = (
    (project.findProperty("OMNI_VERSION_CODE") as? String)
        ?: System.getenv("OMNI_VERSION_CODE")
    )
    ?.trim()
    ?.toIntOrNull()
    ?: computeSemVerCode(omniVersionName)

val localSigningProps = Properties().apply {
    val propsFile = file("${System.getProperty("user.home")}/.omnivoice/signing.properties")
    if (propsFile.isFile) {
        propsFile.inputStream().use { load(it) }
    }
}

val releaseKeystorePath: String? = (
    (project.findProperty("OMNI_ANDROID_KEYSTORE_PATH") as? String)
        ?: System.getenv("OMNI_ANDROID_KEYSTORE_PATH")
        ?: localSigningProps.getProperty("storeFile")
    )
    ?.trim()
    ?.takeIf { it.isNotEmpty() }
val releaseStorePassword: String? = (
    System.getenv("OMNI_ANDROID_KEYSTORE_PASSWORD")
        ?: localSigningProps.getProperty("storePassword")
    )
    ?.takeIf { it.isNotEmpty() }
val releaseKeyAlias: String? = (
    System.getenv("OMNI_ANDROID_KEY_ALIAS")
        ?: localSigningProps.getProperty("keyAlias")
    )
    ?.takeIf { it.isNotEmpty() }
val releaseKeyPassword: String? = (
    System.getenv("OMNI_ANDROID_KEY_PASSWORD")
        ?: localSigningProps.getProperty("keyPassword")
    )
    ?.takeIf { it.isNotEmpty() }
val hasReleaseSigning: Boolean = !releaseKeystorePath.isNullOrBlank() &&
    file(releaseKeystorePath).isFile &&
    !releaseStorePassword.isNullOrBlank() &&
    !releaseKeyAlias.isNullOrBlank() &&
    !releaseKeyPassword.isNullOrBlank()

android {
    namespace = "com.omnivoice.spoke"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.omnivoice.spoke"
        minSdk = 29
        targetSdk = 35
        versionCode = omniVersionCode
        versionName = omniVersionName

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        buildConfig = true
    }

    androidResources {
        noCompress += listOf("tflite")
    }

    signingConfigs {
        create("release") {
            if (hasReleaseSigning) {
                storeFile = file(releaseKeystorePath!!)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.1")
    implementation("androidx.camera:camera-core:1.5.1")
    implementation("androidx.camera:camera-camera2:1.5.1")
    implementation("androidx.camera:camera-lifecycle:1.5.1")
    implementation("androidx.camera:camera-view:1.5.1")
    implementation("com.google.mlkit:barcode-scanning:17.3.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.0")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.google.ai.edge.litert:litert:1.4.1")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.1")
}
