// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "OSQVMRunner",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "OSQVMCore", targets: ["OSQVMCore"]),
        .executable(name: "osq-vm", targets: ["osq-vm"]),
        .executable(name: "osq-vm-tests", targets: ["osq-vm-tests"]),
    ],
    targets: [
        .target(name: "OSQVMCore"),
        .executableTarget(name: "osq-vm", dependencies: ["OSQVMCore"]),
        .executableTarget(name: "osq-vm-tests", dependencies: ["OSQVMCore"]),
    ]
)
