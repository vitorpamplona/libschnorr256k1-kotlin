pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

// Magpie's settings plugin puts its publish plugin (com.vitorpamplona.magpie.publish, releases to
// Nostr + Blossom) on the classpath, so build scripts apply that one by id alone. No dependency comes
// from Nostr + Blossom, so it serves no group here.
plugins {
    id("com.vitorpamplona.magpie") version "0.2.3"
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        // libschnorr256k1-kmp (the C library, for the comparison tests) comes from JitPack: only
        // that group, never asked of Maven Central. JitPack builds on Linux, so its JVM artifact
        // has the linux-x86_64 JNI library and no macOS one (the tests skip the C side there).
        exclusiveContent {
            forRepository { maven("https://jitpack.io") }
            filter { includeGroup("com.github.vitorpamplona.libschnorr256k1-kmp") }
        }
    }
}

rootProject.name = "libschnorr256k1-kotlin"
include(":schnorr256k1-kotlin")
