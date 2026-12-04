import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

// 正式签名凭据只从本机文件读取；缺失时 release 保持未签名，debug 仍可独立构建。
val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) keystorePropsFile.inputStream().use { load(it) }
}
val hasReleaseSigning = listOf("storeFile", "storePassword", "keyAlias", "keyPassword")
    .all { !keystoreProps.getProperty(it).isNullOrBlank() }

android {
    namespace = "com.henglie.sealchest"
    // 项目锁定的 SDK 基线；本机安装状态不作为版本来源。
    compileSdk = 36

    // 与已移植的 native 核心配套，按此版本准备 SDK。
    ndkVersion = "30.0.14904198"

    defaultConfig {
        applicationId = "com.henglie.sealchest"
        minSdk = 23
        targetSdk = 36
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // 版本号：0.4（2026-12-04 恒烈授权升级：外部文件管理器/OTG/卓易通打开入口、
        //   凭据与门禁异常加固、全量容器数据安全性审计修复、FAT 扩簇与前台服务闪退修复、
        //   设置内一键安全回归快测与 42 项全量自检）。
        // 0.3（2026-07-24 恒烈授权升级：NTFS 桌面 VeraCrypt 全簇互通达标——
        //   8K VC 容器真机 chkdsk 三阶段零错误，8K/16K/32K/64K 独立裁判字节验证通过，
        //   cpib 根因修复，详见 NTFS_修复进展_0720.md）。
        // 0.2（2026-07-11 恒烈授权：UI 改进 + 16 国语言 + 酒红色锁图标）。
        // 日常功能开发、bug 修复一律不动版本号；仅「同步上游 VeraCrypt」或「重大互通里程碑」
        // 且经恒烈同意时才可升。版本与同步流程见 docs/development.md。
        versionCode = 7
        versionName = "0.4"

        // 供应链透明信息：把「编进这个 APK 的上游 VeraCrypt 到底是哪个版本 / commit」
        // 与构建环境编入 BuildConfig，关于页直接读，单一真相源与实际构建绑定。
        // 同步上游后必须核对这些字段；流程见 docs/upstream.md。
        buildConfigField("String", "VC_UPSTREAM_VERSION", "\"1.26.29\"")
        buildConfigField("String", "VC_UPSTREAM_COMMIT", "\"21dba20af41101e59c36bf9a29c26af2870d30b3\"")
        buildConfigField("String", "VC_UPSTREAM_REPO", "\"github.com/veracrypt/VeraCrypt\"")
        buildConfigField("String", "BUILD_TOOLCHAIN", "\"NDK 30.0.14904198 · CMake 3.22.1 · C11/C++17\"")
        buildConfigField("String", "BUILD_ABIS", "\"arm64-v8a, armeabi-v7a, x86_64\"")

        // JNI 层（VeraCrypt 解密核心）。arm64-v8a 主流，armeabi-v7a 覆盖老 ARM，
        // x86_64 给模拟器调试。
        ndk {
            abiFilters += listOf("armeabi-v7a", "arm64-v8a", "x86_64")
        }
        externalNativeBuild {
            cmake {
                // C++17。VeraCrypt C 核心走 CRYPTOPP_DISABLE_ASM 纯 C 路径。
                // 隐藏符号缩小攻击面，只导出 JNI_OnLoad 与 Java_ 符号。
                cppFlags += listOf("-std=c++17", "-fvisibility=hidden")
                arguments += "-DANDROID_STL=c++_shared"
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    signingConfigs {
        // 正式发行签名。凭据从 keystore.properties 读（不入版本控制）；缺文件时留空，
        // release 构建会回退到未签名——本机发行前须确保 keystore.properties 就位。
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        debug {
            isMinifyEnabled = false
            applicationIdSuffix = ".debug"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            // 无正式凭据时生成 unsigned APK，禁止把 debug 证书伪装成发行签名。
            signingConfig = signingConfigs.findByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            // bouncycastle 1.79 与 jspecify 1.0.0 都带此多版本 jar 清单，合并冲突，排除。
            excludes += "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
        }
    }

    // 16 国语言全部打包进 APK（zh/en/fr/de/es/ja/ko/ru/it/pt/nl/ar/hi/tr/pl/vi）。
    // 早期仅 en/zh 是因为还没做翻译；现在翻译齐全，放开过滤。
    androidResources {
    }

    // 单元测试 fork 出的 JVM 默认按系统码页（本机中文 GBK）解析 classpath，
    // 项目路径含中文「我的项目源码」→ kotlin-classes 目录路径被损坏 → ClassNotFoundException。
    // 强制 fork JVM 用 UTF-8 解码文件名，classpath 中文路径才正确。
    testOptions {
        unitTests.all {
            it.jvmArgs("-Dfile.encoding=UTF-8", "-Dsun.jnu.encoding=UTF-8")
            // 把宿主的 ntfs.emit.dir 透传给 fork 的 test JVM（NtfsEmitRawTest 用它选输出目录）。
            System.getProperty("ntfs.emit.dir")?.let { d -> it.systemProperty("ntfs.emit.dir", d) }
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.process)
    implementation(libs.androidx.activity.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.androidx.material.icons.extended)
    debugImplementation(libs.androidx.ui.tooling)

    // SAF 选容器文件 / 持久化 URI 读权限
    implementation(libs.androidx.documentfile)

    // Media3：内置加密媒体播放器（ExoPlayer + PlayerView），播放容器内视频/音频。
    implementation(libs.androidx.media3.exoplayer)
    implementation(libs.androidx.media3.ui)

    // PIN 锁：Argon2id 派生（BouncyCastle）+ 哈希存 EncryptedSharedPreferences
    implementation(libs.bouncycastle.bcprov)
    implementation(libs.androidx.security.crypto)

    // 生物识别：BiometricPrompt 解锁 PIN 门禁（指纹/面部）
    implementation(libs.androidx.biometric)

    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.junit)
}
