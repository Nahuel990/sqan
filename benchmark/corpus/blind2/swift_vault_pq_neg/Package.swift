// swift-tools-version:6.0
import PackageDescription

let package = Package(
    name: "PQVault",
    platforms: [.iOS(.v26), .macOS(.v26)],
    targets: [.target(name: "PQVault", path: "Sources/PQVault")]
)
