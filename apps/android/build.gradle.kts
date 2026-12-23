// SPDX-License-Identifier: GPL-3.0-or-later WITH LicenseRef-Kinfold-AppStore-Exception
import java.util.Base64

plugins {
    id("com.android.application") version "9.5.1"
    // The Android plugin compiles Kotlin itself; this pins the Kotlin compiler it uses to the core's.
    kotlin("jvm") version "2.4.21" apply false
    // Compose's compiler plugin, which ships with Kotlin and has its version
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.21"
}

// The test server's certificate, in a build for the emulator test; empty in any other.
val testCa = providers.gradleProperty("kinfold.cacert").orNull?.let { Base64.getEncoder().encodeToString(File(it).readBytes()) } ?: ""

// The project's own signing key, where the build is given it (.github/workflows/android-build.yml): a
// PKCS #12 file, whose key has the file's password and the alias "kinfold".
val releaseKey = providers.environmentVariable("KINFOLD_KEYSTORE").orNull

android {
    namespace = "ca.gureet.kinfold"
    // Android 17's API in its first minor release (37.1), which Compose 1.13 asks to be compiled
    // against; OkHttp, inside the core, asks for 37
    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "ca.gureet.kinfold"
        // Android 10, the first with TLS 1.3 of its own, and the oldest the core supports
        minSdk = 29
        targetSdk = 36
        // Which build this is, for Settings and the log (../version.sh)
        val (number, commit) = providers.exec { commandLine("sh", file("../version.sh")) }.standardOutput.asText.get().trim().split(' ')
        versionCode = number.toInt()
        versionName = "0.1-$commit"
        // A build for the emulator test only (emulator-test.sh): it trusts the test server's own
        // certificate, given as -Pkinfold.cacert, and takes its first steps from the intent that
        // starts it. A build without the property trusts the system's certificates, and the
        // person does everything on the screen.
        buildConfigField("String", "TEST_CA", "\"$testCa\"")
        // Another app than the real one, by its ID and its name: any app on the phone can give a
        // test build its steps, and nobody should take one for Kinfold, or install it over it.
        if (testCa.isNotEmpty()) applicationIdSuffix = ".test"
        manifestPlaceholders["label"] = if (testCa.isEmpty()) "Kinfold" else "Kinfold TEST"
        // MapLibre's native library, for the phones' processors only (13 MB each); an emulator
        // test adds its own with -Pkinfold.abis=x86_64.
        ndk {
            abiFilters += (providers.gradleProperty("kinfold.abis").orNull ?: "arm64-v8a").split(',')
        }
    }

    sourceSets {
        getByName("main") {
            // The map's style, glyphs and world map, which both apps carry (../maps).
            assets.srcDir("../maps/assets")
            // What only a test build does, or nothing in its place
            kotlin.srcDir(if (testCa.isEmpty()) "src/shipped/kotlin" else "src/testbuild/kotlin")
        }
    }

    // MapLibre reads a PMTiles archive in pieces, which an archive compressed inside the APK can't give.
    androidResources {
        noCompress += "pmtiles"
    }

    buildFeatures {
        buildConfig = true
        compose = true
    }

    signingConfigs {
        if (releaseKey != null) {
            create("release") {
                storeFile = file(releaseKey)
                storePassword = providers.environmentVariable("KINFOLD_KEYSTORE_PASSWORD").get()
                keyAlias = "kinfold"
                keyPassword = storePassword
            }
        }
    }

    buildTypes {
        // What goes on the phones: not debuggable, so that battery and timing are the app's own,
        // and signed with the project's key, or with the build machine's debug key without it.
        release {
            // R8 is off, so nothing is stripped. If it is ever turned on, X-Wing needs a keep rule
            // that tink-android doesn't ship: the system's Conscrypt makes the key specs Tink asks
            // for through their one public constructor, by reflection, and nothing else calls it:
            //   -keep class com.google.crypto.tink.hybrid.internal.HpkeKeyCreator$HpkeRawKeySpec { <init>(byte[]); }
            // Without it key generation would fail in release builds only, and the phone would be
            // classical; the core's device test of X-Wing runs unminified and would not see it.
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName(if (releaseKey != null) "release" else "debug")
        }
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
    }
}

kotlin {
    compilerOptions {
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    // The shared core, from ../../core (settings.gradle.kts): the client layer, OkHttp's transport
    // and Tink's cryptography
    implementation("ca.gureet.kinfold:core")
    // Coroutines for the app's own work, the version the core uses
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    // Jetpack Compose with Material 3, the app's UI, at the versions this bill of materials names
    implementation(platform("androidx.compose:compose-bom:2026.11.01"))
    implementation("androidx.compose.material3:material3")
    // Compose inside an Activity, and the launchers that ask for permissions
    implementation("androidx.activity:activity-compose:1.13.0")
    // The map, drawn from the world map inside the app and the region downloaded from the server,
    // both PMTiles archives on the phone. The OpenGL ES build, which every phone and emulator draws.
    implementation("org.maplibre.gl:android-sdk-opengl:13.8.0")
    // QR codes, drawn and read on the phone: the invite, and the server's setup code
    implementation("com.google.zxing:core:3.5.4")
    // kotlin.test on JUnit 4, the runner Android's host tests use
    testImplementation(kotlin("test-junit"))
}
