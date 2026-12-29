// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "SkillGuard",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "SkillGuardCore", targets: ["SkillGuardCore"]),
        .executable(name: "skillguard-cli", targets: ["SkillGuardCLI"]),
    ],
    targets: [
        .target(
            name: "SkillGuardCore",
            path: "Sources/SkillGuardCore",
            resources: [
                .copy("Resources/rules.json")
            ]
        ),
        .executableTarget(
            name: "SkillGuardCLI",
            dependencies: ["SkillGuardCore"],
            path: "Sources/SkillGuardCLI"
        ),
        .testTarget(
            name: "SkillGuardCoreTests",
            dependencies: ["SkillGuardCore"],
            path: "Tests/SkillGuardCoreTests"
        ),
    ]
)
