pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}

rootProject.name = "hibou-intellij"

plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
}
