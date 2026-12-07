plugins {
    kotlin("jvm") version "2.0.21"
    id("io.ktor.plugin") version "3.0.1"
}

dependencies {
    implementation("io.ktor:ktor-server-netty:3.0.1")
    implementation("io.ktor:ktor-server-auth-jwt:3.0.1")
    implementation("com.auth0:java-jwt:4.4.0")
}
