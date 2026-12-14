plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.xiyue.adshield"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.xiyue.adshield"
        minSdk = 26
        targetSdk = 36
        versionCode = 11
        versionName = "0.2.4"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }
}

dependencies {
    // 注意：这些版本是按「AAR 里 minCompileSdk <= 36」挑的，不是最新的。
    // 最新的 Compose 2026.x 要求 compileSdk 37 + AGP 9.1+，会直接把构建卡死。
    implementation("androidx.core:core-ktx:1.17.0")            // minCompileSdk 36
    implementation("androidx.activity:activity-compose:1.11.0") // minCompileSdk 36
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.9.4")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")

    implementation("androidx.compose.ui:ui:1.9.4")               // minCompileSdk 35
    implementation("androidx.compose.ui:ui-tooling-preview:1.9.4")
    implementation("androidx.compose.material3:material3:1.3.2") // minCompileSdk 34
    debugImplementation("androidx.compose.ui:ui-tooling:1.9.4")

    testImplementation("junit:junit:4.13.2")
}
