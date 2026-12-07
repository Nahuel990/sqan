// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "HealthSync",
    platforms: [.iOS(.v16), .macOS(.v13)],
    targets: [.target(name: "HealthSync", path: "Sources/HealthSync")]
)
