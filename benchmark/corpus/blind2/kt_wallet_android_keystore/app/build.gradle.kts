plugins {
    id("com.android.application") version "8.7.1"
    kotlin("android") version "2.0.21"
}

android {
    namespace = "com.example.wallet"
    compileSdk = 35
    defaultConfig { minSdk = 28 }
}

dependencies {
    implementation("androidx.biometric:biometric:1.1.0")
}
