plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.ligend.vpn"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.ligend.vpn"
        minSdk = 26
        targetSdk = 34
        versionCode = 43
        versionName = "4.2.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    kotlinOptions {
        jvmTarget = "1.8"
    }
    buildFeatures {
        buildConfig = true
    }
}

// The Windows app and this one show the same page: ligend2/desktop/ui.html.
val copyUi by tasks.registering(Copy::class) {
    from("../../ligend2/desktop/ui.html")
    into(layout.buildDirectory.dir("generated/uiAssets"))
}
android.sourceSets["main"].assets.srcDir(layout.buildDirectory.dir("generated/uiAssets"))
tasks.named("preBuild") { dependsOn(copyUi) }

dependencies {
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.1")
    implementation("net.jpountz.lz4:lz4:1.3.0")
    // Ligend v2 core (built from ../ligend2 with gomobile, see ligend2/README.md)
    implementation(files("libs/ligend.aar"))
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}
