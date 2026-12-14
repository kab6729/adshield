plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// 固定签名：keystore 不放进仓库，由 CI 从 GitHub Secrets 还原到 ADSHIELD_KEYSTORE_FILE。
val keystorePath = System.getenv("ADSHIELD_KEYSTORE_FILE")
val storePasswordEnv = System.getenv("ADSHIELD_KEYSTORE_PASSWORD")
val keyAliasEnv = System.getenv("ADSHIELD_KEY_ALIAS")
val keyPasswordEnv = System.getenv("ADSHIELD_KEY_PASSWORD")
val signingReady = !keystorePath.isNullOrBlank() && file(keystorePath).exists() &&
    !storePasswordEnv.isNullOrBlank() && !keyAliasEnv.isNullOrBlank() && !keyPasswordEnv.isNullOrBlank()

// 缺签名配置时直接失败，绝不悄悄退回随机 debug 签名（那会导致覆盖安装失败）
if (gradle.startParameter.taskNames.any { it.contains("Release", ignoreCase = true) } && !signingReady) {
    throw GradleException(
        "Release 构建需要固定签名：请设置 ADSHIELD_KEYSTORE_FILE / ADSHIELD_KEYSTORE_PASSWORD / " +
            "ADSHIELD_KEY_ALIAS / ADSHIELD_KEY_PASSWORD（GitHub Secrets）"
    )
}

android {
    namespace = "com.xiyue.adshield"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.xiyue.adshield"
        minSdk = 26
        targetSdk = 36
        versionCode = 14
        versionName = "0.2.7"
    }

    signingConfigs {
        create("release") {
            if (signingReady) {
                storeFile = file(keystorePath!!)
                storePassword = storePasswordEnv
                keyAlias = keyAliasEnv
                keyPassword = keyPasswordEnv
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (signingReady) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            // 本地调试仍用 debug 签名，不参与发布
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
