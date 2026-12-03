import Darwin
import Foundation
import OSQVMCore

enum TestFailure: Error { case failed(String) }
func expect(_ condition: @autoclosure () throws -> Bool, _ name: String) throws { guard try condition() else { throw TestFailure.failed(name) } }
func rejects(_ name: String, _ operation: () throws -> Void) throws { do { try operation(); throw TestFailure.failed(name) } catch is RunnerError {} }
func caughtRunnerError(_ name: String, _ operation: () throws -> Void) throws -> RunnerError {
    do { try operation() } catch let error as RunnerError { return error }
    throw TestFailure.failed(name)
}
func throwAfterRegisteringCleanup(_ owner: RuntimeResourceOwner) throws {
    defer { try? owner.cleanup() }
    throw TestFailure.failed("intentional cleanup path")
}
func artifact(_ path: String, _ data: Data) -> [String: Any] { ["path": path, "bytes": data.count, "sha256": ManifestLoader.sha256(data)] }
let validKeyBase64 = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
let validKeyFingerprint = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA"
let validKeyData = Data("ssh-ed25519 \(validKeyBase64) fixture-comment\n".utf8)
func fixture(_ mutate: ((inout [String: Any]) -> Void)? = nil) throws -> (URL, URL) {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString), directory = root.appendingPathComponent("out/artifacts/test")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    let kernel = Data("kernel".utf8), initramfs = Data("initramfs".utf8), disk = Data("disk".utf8)
    try kernel.write(to: directory.appendingPathComponent("kernel")); try initramfs.write(to: directory.appendingPathComponent("initramfs")); try disk.write(to: directory.appendingPathComponent("disk.raw"))
    try FileManager.default.setAttributes([.posixPermissions: 0o444], ofItemAtPath: directory.appendingPathComponent("disk.raw").path)
    var json: [String: Any] = ["schema_version": 1, "product": "OS-Q", "version": "test", "architecture": "arm64", "artifacts": ["kernel": artifact("out/artifacts/test/kernel", kernel), "initramfs": artifact("out/artifacts/test/initramfs", initramfs), "base_disk": artifact("out/artifacts/test/disk.raw", disk)], "kernel_command_line": "root=/dev/vda console=hvc0", "repository_share": ["tag": "osq-repo", "mount_path": "/run/osq/repo", "apt_source": "file:/run/osq/repo", "read_only": true], "base_disk_policy": ["finalized_mode": "read-only", "stateful_boot_mode": "named-disposable-full-copy"], "build_input_set_sha256": String(repeating: "a", count: 64)]
    mutate?(&json); let manifest = directory.appendingPathComponent("artifact-manifest.json"); try JSONSerialization.data(withJSONObject: json).write(to: manifest); return (root, manifest)
}

do {
    let options = try RunnerOptions.parse(["--cpus", "4", "--memory-mib", "1024", "--disk-mode", "disposable-full-copy", "--disk-name", "case-1", "--noninteractive", "--timeout-seconds", "9"])
    try expect(options.cpuCount == 4 && options.memoryMiB == 1024 && options.diskMode == .disposableFullCopy && options.diskName == "case-1" && options.noninteractive, "option parsing")
    let consoleOnly = try RunnerOptions.parse([])
    try expect(consoleOnly.sshPublicKeyPath == nil && !consoleOnly.requireSSH && consoleOnly.diskMode == .readOnly && consoleOnly.diskName == nil, "console-only CLI row")
    let preflightOnly = try RunnerOptions.parse(["--preflight-only"])
    try expect(preflightOnly.preflightOnly && preflightOnly.diskMode == .readOnly, "manifest-only CLI preflight row")
    let optionalSSH = try RunnerOptions.parse(["--ssh-public-key", "key.pub"])
    try expect(optionalSSH.sshPublicKeyPath == "key.pub" && !optionalSSH.requireSSH && optionalSSH.diskMode == .disposableFullCopy && optionalSSH.diskName?.range(of: "^osq-ssh-[0-9a-f-]{36}$", options: .regularExpression) != nil, "optional SSH CLI row auto disposable")
    let requiredSSH = try RunnerOptions.parse(["--ssh-public-key", "key.pub", "--require-ssh"])
    try expect(requiredSSH.requireSSH && requiredSSH.diskMode == .disposableFullCopy && requiredSSH.diskName != optionalSSH.diskName, "required SSH CLI row unique disposable")
    let missingKeyError = try caughtRunnerError("required SSH without key") { _ = try RunnerOptions.parse(["--require-ssh"]) }
    try expect(missingKeyError == .sshKeyRequired && missingKeyError.exitCode == 64 && missingKeyError.description == "OSQ_E_SSH_KEY_REQUIRED", "required SSH preflight exact error")
    try rejects("SSH explicit read-only conflict") { _ = try RunnerOptions.parse(["--ssh-public-key", "key.pub", "--disk-mode", "read-only"]) }
    try rejects("SSH caller disk-name conflict") { _ = try RunnerOptions.parse(["--ssh-public-key", "key.pub", "--disk-name", "caller"]) }
    try rejects("duplicate SSH key option") { _ = try RunnerOptions.parse(["--ssh-public-key", "a", "--ssh-public-key", "b"]) }
    try rejects("unknown option") { _ = try RunnerOptions.parse(["--unknown"]) }
    let rosettaOptions = try RunnerOptions.parse(["--rosetta"])
    try expect(rosettaOptions.rosetta && rosettaOptions.diskMode == .disposableFullCopy && rosettaOptions.diskName?.range(of: "^osq-rosetta-[0-9a-f-]{36}$", options: .regularExpression) != nil, "Rosetta CLI auto disposable")
    let sshRosettaOptions = try RunnerOptions.parse(["--ssh-public-key", "key.pub", "--project-share", ".", "--rosetta"])
    try expect(sshRosettaOptions.rosetta && sshRosettaOptions.diskMode == .disposableFullCopy && sshRosettaOptions.diskName?.range(of: "^osq-ssh-[0-9a-f-]{36}$", options: .regularExpression) != nil, "SSH and Rosetta share one disposable disk")
    try rejects("Rosetta explicit read-only conflict") { _ = try RunnerOptions.parse(["--rosetta", "--disk-mode", "read-only"]) }
    try rejects("Rosetta caller disk-name conflict") { _ = try RunnerOptions.parse(["--rosetta", "--disk-name", "caller"]) }
    let guiOptions = try RunnerOptions.parse(["--gui", "--state", "default"])
    try expect(guiOptions.gui && guiOptions.stateName == "default" && guiOptions.diskMode == .disposableFullCopy && guiOptions.diskName?.range(of: "^osq-gui-[0-9a-f-]{36}$", options: .regularExpression) != nil, "GUI CLI auto disposable with named state")
    try expect(guiOptions.cpuCount >= 2 && guiOptions.cpuCount <= 8 && guiOptions.memoryMiB >= 2048 && guiOptions.memoryMiB <= 8192, "GUI defaults scale CPU and memory with the host")
    let pinnedGUI = try RunnerOptions.parse(["--gui", "--cpus", "3", "--memory-mib", "3000"])
    try expect(pinnedGUI.cpuCount == 3 && pinnedGUI.memoryMiB == 3000, "explicit GUI CPU and memory win")
    try rejects("GUI explicit read-only conflict") { _ = try RunnerOptions.parse(["--gui", "--disk-mode", "read-only"]) }
    try rejects("unsafe state name") { _ = try RunnerOptions.parse(["--state", "../escape"]) }
    let guiModel = try VMConfigurationModel.validated(options: guiOptions, commandLine: "root=/dev/vda console=hvc0", displayScale: 2)
    let guiTokens = guiModel.commandLine.split(separator: " ")
    try expect(guiModel.graphics && guiModel.stateDisk && !guiTokens.contains("systemd.unit=multi-user.target") && guiTokens.filter({ $0 == "systemd.mount-extra=/dev/vdb:/home:ext4:nodev,nosuid,x-systemd.requires=osq-state.service" }).count == 1 && guiTokens.contains("osq.display_scale=2") && guiTokens.contains(where: { $0.hasPrefix("osq.tz=") }), "GUI model keeps graphical target and opts into state disk")
    try rejects("reserved state token in manifest") { _ = try VMConfigurationModel.validated(options: RunnerOptions(), commandLine: "root=/dev/vda console=hvc0 systemd.mount-extra=/dev/vdb:/home") }
    try rejects("reserved display scale token in manifest") { _ = try VMConfigurationModel.validated(options: RunnerOptions(), commandLine: "root=/dev/vda console=hvc0 osq.display_scale=2") }
    try rejects("reserved unit token in manifest") { _ = try VMConfigurationModel.validated(options: RunnerOptions(), commandLine: "root=/dev/vda console=hvc0 systemd.unit=rescue.target") }
    let stateDirectory = FileManager.default.temporaryDirectory.appendingPathComponent("osq-state-test-\(UUID().uuidString)")
    defer { try? FileManager.default.removeItem(at: stateDirectory) }
    let firstState = try StateDisk(directory: stateDirectory, name: "dev")
    let stateSize = (try FileManager.default.attributesOfItem(atPath: firstState.url.path)[.size] as? NSNumber)?.int64Value
    try expect(stateSize == Int64(StateDisk.sizeBytes), "state disk is created at its fixed sparse size")
    try rejects("concurrent state disk attach") { _ = try StateDisk(directory: stateDirectory, name: "dev") }
    firstState.release()
    let reopened = try StateDisk(directory: stateDirectory, name: "dev")
    try expect(reopened.url == firstState.url, "state disk reattaches after release")
    reopened.release()

    let (validRoot, validManifest) = try fixture(); defer { try? FileManager.default.removeItem(at: validRoot) }
    try expect(try ManifestLoader.load(url: validManifest, repositoryRoot: validRoot).manifest.product == "OS-Q", "valid manifest")
    let protectedBase = validRoot.appendingPathComponent("out/artifacts/test/disk.raw")
    try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: protectedBase.path)
    let writableBaseError = try caughtRunnerError("writable finalized base") { _ = try ManifestLoader.load(url: validManifest, repositoryRoot: validRoot) }
    try expect(writableBaseError.exitCode == 65 && writableBaseError.description == "OSQ_E_VALIDATION: base disk must be a regular non-symlink file with mode 0444", "NG-007 writable base stable preflight rejection")
    try FileManager.default.setAttributes([.posixPermissions: 0o444], ofItemAtPath: protectedBase.path)
    for kind in ["schema", "identity", "architecture", "unknown", "size", "digest", "missing", "command", "repository", "policy"] {
        let (root, manifest) = try fixture { json in
            switch kind {
            case "schema": json["schema_version"] = 2
            case "identity": json["product"] = "other"
            case "architecture": json["architecture"] = "amd64"
            case "unknown": json["invented"] = true
            case "command": json["kernel_command_line"] = "quiet"
            case "repository": json["repository_share"] = ["tag": "other", "mount_path": "/run/osq/repo", "apt_source": "file:/run/osq/repo", "read_only": true]
            case "policy": json["base_disk_policy"] = ["finalized_mode": "writable", "stateful_boot_mode": "named-disposable-full-copy"]
            case "missing": var artifacts = json["artifacts"] as! [String: Any]; var kernel = artifacts["kernel"] as! [String: Any]; kernel["path"] = "out/artifacts/test/missing"; artifacts["kernel"] = kernel; json["artifacts"] = artifacts
            default: var artifacts = json["artifacts"] as! [String: Any]; var kernel = artifacts["kernel"] as! [String: Any]; kernel[kind == "size" ? "bytes" : "sha256"] = kind == "size" ? 99 : String(repeating: "b", count: 64); artifacts["kernel"] = kernel; json["artifacts"] = artifacts
            }
        }; defer { try? FileManager.default.removeItem(at: root) }; try rejects("manifest rejection \(kind)") { _ = try ManifestLoader.load(url: manifest, repositoryRoot: root) }
    }

    let model = try VMConfigurationModel.validated(options: RunnerOptions(), commandLine: "root=/dev/vda console=hvc0")
    try expect(model.cpuCount == 2 && model.memoryBytes == 768 * 1_048_576 && model.diskReadOnly && model.repositoryReadOnly && model.hasNAT && model.entropyDeviceCount == 1 && model.balloonDeviceCount == 1 && model.commandLine.hasSuffix("init=/usr/lib/systemd/systemd systemd.unit=multi-user.target") && !model.commandLine.contains("osq.display_scale") && !model.graphics && !model.stateDisk && model.directoryShareTags == ["osq-repo"] && model.rosettaShareTag == nil, "configuration model")
    var bad = RunnerOptions(); bad.cpuCount = 0; try rejects("host CPU bounds") { _ = try VMConfigurationModel.validated(options: bad, commandLine: "x") }; bad = RunnerOptions(); bad.memoryMiB = -1; try rejects("host memory bounds") { _ = try VMConfigurationModel.validated(options: bad, commandLine: "x") }

    var validatedRosettaTag: String?
    let rosettaModel = try VMConfigurationModel.validated(
        options: rosettaOptions,
        commandLine: "root=/dev/vda console=hvc0",
        rosettaAvailability: .installed,
        validateVirtioFSTag: { validatedRosettaTag = $0 }
    )
    try expect(
        validatedRosettaTag == RosettaConfigurationModel.virtioFSTag &&
        rosettaModel.rosettaShareTag == "osq-rosetta" &&
        rosettaModel.directoryShareTags == ["osq-repo", "osq-rosetta"] &&
        !rosettaModel.diskReadOnly && rosettaModel.repositoryReadOnly &&
        rosettaModel.commandLine.split(separator: " ").filter({ $0 == "osq.rosetta=1" }).count == 1,
        "installed Rosetta tag share command-line and disposable policy"
    )
    let combinedModel = try VMConfigurationModel.validated(
        options: sshRosettaOptions,
        commandLine: "root=/dev/vda console=hvc0",
        rosettaAvailability: .installed,
        validateVirtioFSTag: { _ in }
    )
    try expect(combinedModel.directoryShareTags == ["osq-repo", "osq-project", "osq-init", "osq-rosetta"] && combinedModel.rosettaShareTag == "osq-rosetta", "Rosetta preserves existing directory shares")
    try expect(RosettaConfigurationModel.installationPolicy == .never, "Rosetta installation policy is never")
    for (availability, expected) in [
        (RosettaHostAvailability.notSupported, RunnerError.rosettaNotSupported),
        (.notInstalled, .rosettaNotInstalled),
        (.unknown(rawValue: 99), .rosettaAvailabilityUnknown(99)),
    ] {
        let error = try caughtRunnerError("Rosetta availability \(availability)") {
            _ = try VMConfigurationModel.validated(
                options: rosettaOptions,
                commandLine: "root=/dev/vda console=hvc0",
                rosettaAvailability: availability,
                validateVirtioFSTag: { _ in throw TestFailure.failed("tag validation before installed state") }
            )
        }
        try expect(error == expected && error.exitCode == 78, "Rosetta reasoned preflight \(availability)")
    }
    try expect(RunnerError.rosettaNotSupported.description == "OSQ_E_ROSETTA_NOT_SUPPORTED" && RunnerError.rosettaNotInstalled.description == "OSQ_E_ROSETTA_NOT_INSTALLED" && RunnerError.rosettaAvailabilityUnknown(99).description == "OSQ_E_ROSETTA_AVAILABILITY_UNKNOWN: raw=99", "Rosetta stable availability diagnostics")
    try rejects("Rosetta fixed tag validation") {
        _ = try VMConfigurationModel.validated(options: rosettaOptions, commandLine: "root=/dev/vda console=hvc0", rosettaAvailability: .installed, validateVirtioFSTag: { _ in throw RunnerError.validation("rejected tag") })
    }
    try rejects("Rosetta reserved kernel opt-in") {
        _ = try VMConfigurationModel.validated(options: RunnerOptions(), commandLine: "root=/dev/vda console=hvc0 osq.rosetta=1")
    }

    let diskRoot = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString); try FileManager.default.createDirectory(at: diskRoot, withIntermediateDirectories: true); defer { try? FileManager.default.removeItem(at: diskRoot) }
    let invalidSerialError = try caughtRunnerError("invalid requested serial log") {
        _ = try EvidenceWriter.openRequestedSerialLog(path: diskRoot.path)
    }
    try expect(invalidSerialError.exitCode == 70 && invalidSerialError.description == "OSQ_E_VM: cannot open requested serial log: \(diskRoot.path)", "requested serial log path is typed and fail closed before VM start")
    try expect(EvidenceWriter.serialLogOpenFlags & O_NONBLOCK != 0, "requested serial log open is nonblocking until regular-file validation")
    let serialTarget = diskRoot.appendingPathComponent("serial-target.log")
    try Data("preserve\n".utf8).write(to: serialTarget)
    let serialSymlink = diskRoot.appendingPathComponent("serial-link.log")
    try FileManager.default.createSymbolicLink(at: serialSymlink, withDestinationURL: serialTarget)
    let serialSymlinkError = try caughtRunnerError("requested serial log symlink") {
        _ = try EvidenceWriter.openRequestedSerialLog(path: serialSymlink.path)
    }
    try expect(serialSymlinkError.exitCode == 70 && (try Data(contentsOf: serialTarget)) == Data("preserve\n".utf8), "requested serial log rejects symlink without truncating target")
    let serialFIFO = diskRoot.appendingPathComponent("serial.fifo")
    try expect(mkfifo(serialFIFO.path, 0o600) == 0, "serial FIFO fixture")
    let serialFIFOError = try caughtRunnerError("requested serial log FIFO") {
        _ = try EvidenceWriter.openRequestedSerialLog(path: serialFIFO.path)
    }
    try expect(serialFIFOError.exitCode == 70, "requested serial log rejects FIFO without blocking")
    let serialPath = diskRoot.appendingPathComponent("serial.log")
    let serialHandle = try EvidenceWriter.openRequestedSerialLog(path: serialPath.path)
    let serialFlags = fcntl(serialHandle.fileDescriptor, F_GETFL)
    try expect(serialFlags >= 0 && serialFlags & O_NONBLOCK == 0, "requested regular serial log clears nonblocking mode after validation")
    try EvidenceWriter.writeRequestedSerialData(Data("serial evidence\n".utf8), to: serialHandle, path: serialPath.path)
    try EvidenceWriter.closeRequestedSerialLog(serialHandle, path: serialPath.path)
    try expect(try Data(contentsOf: serialPath) == Data("serial evidence\n".utf8), "requested serial log preserves streamed evidence")
    let injectedWriteError = try caughtRunnerError("requested serial streaming failure") {
        try EvidenceWriter.writeRequestedSerialData(Data("x".utf8), to: .standardOutput, path: serialPath.path) { _, _ in
            throw TestFailure.failed("injected serial write failure")
        }
    }
    try expect(injectedWriteError.exitCode == 70 && injectedWriteError.description == "OSQ_E_VM: cannot write requested serial log: \(serialPath.path)", "requested serial streaming failure is typed and fail closed")
    let injectedCloseError = try caughtRunnerError("requested serial close failure") {
        try EvidenceWriter.closeRequestedSerialLog(.standardOutput, path: serialPath.path) { _ in
            throw TestFailure.failed("injected serial close failure")
        }
    }
    try expect(injectedCloseError.exitCode == 70 && injectedCloseError.description == "OSQ_E_VM: cannot close requested serial log: \(serialPath.path)", "requested serial close failure is typed and fail closed")
    let missingRunReport = diskRoot.appendingPathComponent("missing/run.json").path
    let invalidRunReportError = try caughtRunnerError("unwritable requested run report") {
        try EvidenceWriter.validateRequestedRunReportDestination(path: missingRunReport)
    }
    try expect(invalidRunReportError.exitCode == 70 && invalidRunReportError.description == "OSQ_E_VM: cannot write requested run report: \(missingRunReport)", "requested run-report destination is typed and fail closed before VM start")
    let base = diskRoot.appendingPathComponent("base"); try Data("immutable".utf8).write(to: base)
    try FileManager.default.setAttributes([.posixPermissions: 0o444], ofItemAtPath: base.path)
    let baseModeBefore = (try FileManager.default.attributesOfItem(atPath: base.path)[.posixPermissions] as? NSNumber)?.intValue
    let copy = try DisposableDisk(base: base, directory: diskRoot.appendingPathComponent("copies"), name: "run")
    let copyMode = (try FileManager.default.attributesOfItem(atPath: copy.url.path)[.posixPermissions] as? NSNumber)?.intValue
    let baseModeAfterCopy = (try FileManager.default.attributesOfItem(atPath: base.path)[.posixPermissions] as? NSNumber)?.intValue
    try expect(try Data(contentsOf: copy.url) == Data("immutable".utf8) && copyMode == 0o600 && baseModeBefore == 0o444 && baseModeAfterCopy == 0o444, "writable disk full copy preserves read-only base")
    try copy.cleanup()
    let baseModeAfterCleanup = (try FileManager.default.attributesOfItem(atPath: base.path)[.posixPermissions] as? NSNumber)?.intValue
    try expect(!FileManager.default.fileExists(atPath: copy.url.path) && (try Data(contentsOf: base) == Data("immutable".utf8)) && baseModeAfterCleanup == 0o444, "disk cleanup")

    let publicKey = try PublicKeyRecord(data: validKeyData)
    try expect(publicKey.type == "ssh-ed25519" && publicKey.fingerprint == validKeyFingerprint && publicKey.authorizedKeysData == Data("ssh-ed25519 \(validKeyBase64)\n".utf8), "known SSH public-key vector and normalized material")
    let truncatedBlob = Data(publicKey.blob.dropLast()).base64EncodedString()
    let trailingBlob = (publicKey.blob + Data([0])).base64EncodedString()
    for (name, invalid) in [
        ("empty", Data()),
        ("multiple records", Data("ssh-ed25519 \(validKeyBase64)\nssh-ed25519 \(validKeyBase64)\n".utf8)),
        ("authorized_keys options", Data("command=whoami ssh-ed25519 \(validKeyBase64)\n".utf8)),
        ("CR control", Data("ssh-ed25519 \(validKeyBase64)\r\n".utf8)),
        ("tab control", Data("ssh-ed25519\t\(validKeyBase64)\n".utf8)),
        ("invalid base64", Data("ssh-ed25519 !!!!\n".utf8)),
        ("type mismatch", Data("ssh-rsa \(validKeyBase64)\n".utf8)),
        ("blob truncation", Data("ssh-ed25519 \(truncatedBlob)\n".utf8)),
        ("blob trailing data", Data("ssh-ed25519 \(trailingBlob)\n".utf8)),
    ] { try rejects("SSH public key rejection \(name)") { _ = try PublicKeyRecord(data: invalid) } }

    let keyFile = diskRoot.appendingPathComponent("key.pub")
    try validKeyData.write(to: keyFile)
    let keySymlink = diskRoot.appendingPathComponent("key-link.pub")
    try FileManager.default.createSymbolicLink(at: keySymlink, withDestinationURL: keyFile)
    try rejects("SSH public-key symlink") { _ = try PublicKeyRecord(contentsOf: keySymlink) }

    let initShare = try InitShare(publicKey: publicKey, parentDirectory: diskRoot)
    let initEntries = try FileManager.default.contentsOfDirectory(atPath: initShare.directoryURL.path).sorted()
    let directoryMode = (try FileManager.default.attributesOfItem(atPath: initShare.directoryURL.path)[.posixPermissions] as? NSNumber)?.intValue
    let authorizedURL = initShare.directoryURL.appendingPathComponent("authorized_keys")
    let nonceURL = initShare.directoryURL.appendingPathComponent("nonce")
    let authorizedMode = (try FileManager.default.attributesOfItem(atPath: authorizedURL.path)[.posixPermissions] as? NSNumber)?.intValue
    let nonceMode = (try FileManager.default.attributesOfItem(atPath: nonceURL.path)[.posixPermissions] as? NSNumber)?.intValue
    try expect(initEntries == ["authorized_keys", "nonce"] && directoryMode == 0o700 && authorizedMode == 0o400 && nonceMode == 0o400, "osq-init exact entries and modes")
    try expect(try Data(contentsOf: authorizedURL) == publicKey.authorizedKeysData && (try String(contentsOf: nonceURL, encoding: .utf8)) == initShare.nonce && initShare.nonce.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil, "osq-init key nonce and fingerprint material")
    let initDirectory = initShare.directoryURL
    try initShare.cleanup(); try initShare.cleanup()
    try expect(!FileManager.default.fileExists(atPath: initDirectory.path), "osq-init idempotent cleanup")

    let ownedShare = try InitShare(publicKey: publicKey, parentDirectory: diskRoot)
    let ownedDisk = try DisposableDisk(base: base, directory: diskRoot.appendingPathComponent("copies"), name: "owned")
    let owner = RuntimeResourceOwner(); owner.attach(initShare: ownedShare); owner.attach(disposableDisk: ownedDisk)
    let ownedShareURL = ownedShare.directoryURL, ownedDiskURL = ownedDisk.url
    try owner.cleanup(); try owner.cleanup()
    try expect(owner.cleanupCount == 1 && !FileManager.default.fileExists(atPath: ownedShareURL.path) && !FileManager.default.fileExists(atPath: ownedDiskURL.path) && (try Data(contentsOf: base) == Data("immutable".utf8)), "runtime owner normal exact-once cleanup")

    let throwingShare = try InitShare(publicKey: publicKey, parentDirectory: diskRoot)
    let throwingDisk = try DisposableDisk(base: base, directory: diskRoot.appendingPathComponent("copies"), name: "throwing")
    let throwingOwner = RuntimeResourceOwner(); throwingOwner.attach(initShare: throwingShare); throwingOwner.attach(disposableDisk: throwingDisk)
    do { try throwAfterRegisteringCleanup(throwingOwner); throw TestFailure.failed("cleanup throw path did not throw") } catch TestFailure.failed("intentional cleanup path") {}
    try expect(throwingOwner.cleanupCount == 1 && !FileManager.default.fileExists(atPath: throwingShare.directoryURL.path) && !FileManager.default.fileExists(atPath: throwingDisk.url.path), "runtime owner thrown-path cleanup")

    let nonce = String(repeating: "a", count: 64)
    let acknowledgement = SSHKeyAcknowledgement(nonce: nonce, fingerprint: validKeyFingerprint)
    let acknowledgementEvent = StructuredSerialEvent.sshKey(acknowledgement)
    let bootID = UUID(uuidString: "00000000-0000-0000-0000-000000000001")!
    let readinessEvent = StructuredSerialEvent.ready(GuestReadiness(network: true, ssh: true, bootID: bootID))
    try expect(SSHGateModel.requiredTimeoutSeconds == 30.0, "required SSH timeout is exactly 30 seconds")

    var required = SSHGateModel(mode: .required, expectedNonce: nonce, expectedFingerprint: validKeyFingerprint)
    try expect(required.handle(.success(acknowledgementEvent)) == .none && required.status == .waiting, "required SSH ACK-only waits")
    try expect(required.handle(.success(readinessEvent)) == .opened && required.status == .open && required.timedOut() == .none, "required SSH ACK then READY opens")
    var reversed = SSHGateModel(mode: .required, expectedNonce: nonce, expectedFingerprint: validKeyFingerprint)
    try expect(reversed.handle(.success(readinessEvent)) == .none && reversed.handle(.success(acknowledgementEvent)) == .opened, "required SSH READY then ACK opens")
    var optional = SSHGateModel(mode: .optional, expectedNonce: nonce, expectedFingerprint: validKeyFingerprint)
    try expect(optional.timedOut() == .none && optional.status == .observing, "optional SSH no-ACK remains nonblocking")
    try expect(optional.handle(.success(acknowledgementEvent)) == .opened, "optional SSH matching ACK observed")
    try expect(optional.handle(.success(acknowledgementEvent)) == .fail(.sshAcknowledgementMismatch) && optional.status == .failed, "duplicate SSH ACK fails after open")
    var mismatch = SSHGateModel(mode: .optional, expectedNonce: nonce, expectedFingerprint: validKeyFingerprint)
    try expect(mismatch.handle(.success(.sshKey(SSHKeyAcknowledgement(nonce: String(repeating: "b", count: 64), fingerprint: validKeyFingerprint)))) == .fail(.sshAcknowledgementMismatch), "mismatched SSH ACK fails")
    var malformed = SSHGateModel(mode: .required, expectedNonce: nonce, expectedFingerprint: validKeyFingerprint)
    try expect(malformed.handle(.failure(.malformedRecord("OSQ_SSH_KEY"))) == .fail(.sshAcknowledgementMismatch), "malformed structured record fails gate")
    var optionalInvalidReady = SSHGateModel(mode: .optional, expectedNonce: nonce, expectedFingerprint: validKeyFingerprint)
    try expect(optionalInvalidReady.handle(.failure(.malformedRecord("OSQ_READY"))) == .none && optionalInvalidReady.status == .observing, "optional SSH ignores invalid readiness")
    var requiredInvalidReady = SSHGateModel(mode: .required, expectedNonce: nonce, expectedFingerprint: validKeyFingerprint)
    try expect(requiredInvalidReady.handle(.failure(.malformedRecord("OSQ_READY"))) == .none && requiredInvalidReady.timedOut() == .fail(.sshReadyTimeout), "required SSH invalid readiness cannot open gate")
    var ackOnly = SSHGateModel(mode: .required, expectedNonce: nonce, expectedFingerprint: validKeyFingerprint)
    _ = ackOnly.handle(.success(acknowledgementEvent))
    try expect(ackOnly.timedOut() == .fail(.sshReadyTimeout) && ackOnly.status == .failed, "required SSH ACK-only timeout")
    var readyOnly = SSHGateModel(mode: .required, expectedNonce: nonce, expectedFingerprint: validKeyFingerprint)
    _ = readyOnly.handle(.success(readinessEvent))
    try expect(readyOnly.timedOut() == .fail(.sshReadyTimeout), "required SSH READY-only timeout")
    var disabled = SSHGateModel(mode: .disabled)
    try expect(disabled.handle(.failure(.pendingBufferOverflow)) == .none && disabled.status == .disabled, "console-only gate ignores structured protocol")

    var serialEvents: [Result<StructuredSerialEvent, SerialParseFailure>] = []
    let parser = SerialParser(); parser.onStructuredEvent = { serialEvents.append($0) }
    parser.consume(Data("boot\nOSQ_SSH_KEY {\"nonce\":\"\(nonce)\",\"fingerprint\":\"\(validKeyFingerprint)\"}\nOSQ_IP {\"address\":\"192.0.2.10\"}\nOSQ_READY {\"network\":true,\"ssh\":true,\"boot_id\":\"\(bootID.uuidString.lowercased())\"}\nosq login: ".utf8))
    try expect(parser.observation.records.map(\.kind) == ["OSQ_SSH_KEY", "OSQ_IP", "OSQ_READY"] && parser.observation.loginPromptMS != nil, "typed guest record ownership")
    try expect(serialEvents == [.success(acknowledgementEvent), .success(.ip(GuestIPAddress(address: "192.0.2.10"))), .success(readinessEvent)], "typed guest serial values")
    var crlfEvents: [Result<StructuredSerialEvent, SerialParseFailure>] = []
    let crlfParser = SerialParser(); crlfParser.onStructuredEvent = { crlfEvents.append($0) }
    crlfParser.consume(Data("OSQ_SSH_KEY {\"nonce\":\"\(nonce)\",\"fingerprint\":\"\(validKeyFingerprint)\"}\r\nOSQ_IP {\"address\":\"192.0.2.10\"}\r\nOSQ_READY {\"network\":true,\"ssh\":true,\"boot_id\":\"\(bootID.uuidString.lowercased())\"}\r\n".utf8))
    try expect(crlfParser.observation.records.map(\.kind) == ["OSQ_SSH_KEY", "OSQ_IP", "OSQ_READY"] && crlfEvents == serialEvents, "terminal CRLF removes exactly one carriage return")
    var doubleCREvents: [Result<StructuredSerialEvent, SerialParseFailure>] = []
    let doubleCRParser = SerialParser(); doubleCRParser.onStructuredEvent = { doubleCREvents.append($0) }
    doubleCRParser.consume(Data("OSQ_SSH_KEY {\"nonce\":\"\(nonce)\",\"fingerprint\":\"\(validKeyFingerprint)\"}\r\r\n".utf8))
    try expect(doubleCREvents == [.failure(.malformedRecord("OSQ_SSH_KEY"))] && doubleCRParser.observation.records.isEmpty, "terminal handling does not trim arbitrary whitespace")

    for (kind, line) in [
        ("SSH malformed JSON", "OSQ_SSH_KEY nope\n"),
        ("SSH malformed prefix", "OSQ_SSH_KEYX\n"),
        ("SSH extra field", "OSQ_SSH_KEY {\"nonce\":\"\(nonce)\",\"fingerprint\":\"\(validKeyFingerprint)\",\"extra\":true}\n"),
        ("SSH duplicate JSON key", "OSQ_SSH_KEY {\"nonce\":\"\(nonce)\",\"nonce\":\"\(nonce)\",\"fingerprint\":\"\(validKeyFingerprint)\"}\n"),
        ("SSH wrong nonce", "OSQ_SSH_KEY {\"nonce\":\"A\(nonce.dropFirst())\",\"fingerprint\":\"\(validKeyFingerprint)\"}\n"),
        ("IP extra field", "OSQ_IP {\"address\":\"192.0.2.1\",\"extra\":true}\n"),
        ("IP invalid literal", "OSQ_IP {\"address\":\"not-an-ip\"}\n"),
        ("READY extra field", "OSQ_READY {\"network\":true,\"ssh\":true,\"boot_id\":\"\(bootID)\",\"extra\":true}\n"),
        ("READY false", "OSQ_READY {\"network\":false,\"ssh\":true,\"boot_id\":\"\(bootID)\"}\n"),
        ("READY wrong type", "OSQ_READY {\"network\":1,\"ssh\":true,\"boot_id\":\"\(bootID)\"}\n"),
        ("READY invalid UUID", "OSQ_READY {\"network\":true,\"ssh\":true,\"boot_id\":\"x\"}\n"),
    ] {
        var results: [Result<StructuredSerialEvent, SerialParseFailure>] = []
        let strictParser = SerialParser(); strictParser.onStructuredEvent = { results.append($0) }; strictParser.consume(Data(line.utf8))
        try expect(results == [.failure(.malformedRecord(line.hasPrefix("OSQ_SSH_KEY") ? "OSQ_SSH_KEY" : line.hasPrefix("OSQ_IP") ? "OSQ_IP" : "OSQ_READY"))] && strictParser.observation.records.isEmpty, "serial rejection \(kind)")
    }
    var ordinaryEvents: [Result<StructuredSerialEvent, SerialParseFailure>] = []
    let ordinaryParser = SerialParser(); ordinaryParser.onStructuredEvent = { ordinaryEvents.append($0) }; ordinaryParser.consume(Data("ordinary boot output\n".utf8))
    try expect(ordinaryEvents.isEmpty, "ordinary serial remains ignored")
    var overflowEvents: [Result<StructuredSerialEvent, SerialParseFailure>] = []
    let overflowParser = SerialParser(maximumPendingBytes: 8); overflowParser.onStructuredEvent = { overflowEvents.append($0) }; overflowParser.consume(Data("123456789".utf8))
    try expect(overflowEvents == [.failure(.pendingBufferOverflow)], "serial pending buffer overflow is deterministic")
    var cooperative = ShutdownModel()
    try expect(cooperative.request(canRequestStop: true, trigger: .loginPrompt, atMilliseconds: 100) == .requestStop, "cooperative shutdown request")
    cooperative.markRequestStopIssued()
    try expect(cooperative.guestDidStop(atMilliseconds: 135) == .finish, "cooperative shutdown finish")
    let cooperativeEvidence = cooperative.evidence
    try expect(cooperativeEvidence.requestStopIssued && !cooperativeEvidence.forcedStopIssued && cooperativeEvidence.terminalStopReason == .guestDidStop && cooperativeEvidence.shutdownDurationMS == 35, "cooperative shutdown evidence")
    let observationReport = RunObservationReport(runID: "r", observation: parser.observation, shutdown: cooperativeEvidence)
    let reportJSON = try JSONSerialization.jsonObject(with: JSONEncoder().encode(observationReport)) as! [String: Any]
    try expect(observationReport.schemaVersion == 2 && observationReport.guestRecords.count == 3 && observationReport.loginPromptMS != nil && reportJSON["request_stop_issued"] as? Bool == true && reportJSON["forced_stop_issued"] as? Bool == false && reportJSON["terminal_stop_reason"] as? String == "guestDidStop" && reportJSON["shutdown_duration_ms"] as? Int == 35, "versioned lifecycle observation report")
    let runReportPath = diskRoot.appendingPathComponent("run-report.json")
    try EvidenceWriter.writeRequestedRunReport(path: runReportPath.path, report: observationReport)
    let committedReport = try JSONDecoder().decode(RunObservationReport.self, from: Data(contentsOf: runReportPath))
    try expect(committedReport == observationReport, "requested run-report atomic commit preserves lifecycle evidence")
    let terminalBarrier = SerialReadBarrier()
    try expect(terminalBarrier.beginRead(), "terminal serial read enters barrier")
    let terminalReady = Data("osq login: \nOSQ_READY {\"network\":true,\"ssh\":true,\"boot_id\":\"\(bootID.uuidString.lowercased())\"}\n".utf8)
    _ = terminalBarrier.finishRead(terminalReady)
    let terminalParser = SerialParser()
    for chunk in terminalBarrier.finishAndDrain() { terminalParser.consume(chunk) }
    try expect(!terminalBarrier.beginRead() && terminalBarrier.drain().isEmpty, "terminal serial barrier rejects later reads and leaves no queued data")
    let terminalReport = RunObservationReport(runID: "terminal", observation: terminalParser.observation, shutdown: cooperativeEvidence)
    let terminalReportPath = diskRoot.appendingPathComponent("terminal-run-report.json")
    try EvidenceWriter.writeRequestedRunReport(path: terminalReportPath.path, report: terminalReport)
    let terminalCommitted = try JSONDecoder().decode(RunObservationReport.self, from: Data(contentsOf: terminalReportPath))
    let terminalMetrics = MetricsBuilder.build(manifestSHA256: String(repeating: "a", count: 64), buildID: MetricsBuilder.runnerBuildID, runID: "terminal", memoryMiB: 768, observation: terminalParser.observation)
    try expect(terminalCommitted.guestRecords.map(\.kind) == ["OSQ_READY"] && terminalMetrics?.runs.first?.osqReadyMS != nil, "terminal serial chunk is drained into parser run-report and metrics before evidence finalization")
    let inFlightBarrier = SerialReadBarrier()
    try expect(inFlightBarrier.beginRead(), "in-flight terminal read enters barrier")
    DispatchQueue.global().async {
        usleep(10_000)
        inFlightBarrier.finishRead(Data("tail".utf8))
    }
    try expect(inFlightBarrier.finishAndDrain() == [Data("tail".utf8)] && !inFlightBarrier.beginRead(), "terminal barrier waits for an in-flight reader before final drain")
    let failedRunReportWrite = try caughtRunnerError("requested run-report write failure") {
        try EvidenceWriter.writeRequestedRunReport(path: missingRunReport, report: observationReport)
    }
    try expect(failedRunReportWrite.exitCode == 70 && failedRunReportWrite.description == "OSQ_E_VM: cannot write requested run report: \(missingRunReport)", "requested run-report commit failure is typed and fail closed")
    try expect(MetricsBuilder.build(manifestSHA256: String(repeating: "a", count: 64), buildID: "b", runID: "r", memoryMiB: 768, observation: SerialObservation(loginPromptMS: 1, records: [])) == nil, "metrics readiness gate")
    let metrics = MetricsBuilder.build(manifestSHA256: String(repeating: "a", count: 64), buildID: MetricsBuilder.runnerBuildID, runID: "r", memoryMiB: 768, observation: SerialObservation(loginPromptMS: 10, records: [GuestRecord(kind: "OSQ_READY", json: "{}", milliseconds: 20)]))
    let metricsData = try JSONEncoder().encode(metrics)
    let metricsJSON = try JSONSerialization.jsonObject(with: metricsData) as! [String: Any]
    let metricsRunJSON = (metricsJSON["runs"] as! [[String: Any]])[0]
    try expect(metrics?.documentKind == "runner" && metrics?.runs.first?.osqReadyMS == 20 && metrics?.runs.first?.balloonDeviceCount == 1 && metricsRunJSON["idle_used_memory_bytes"] == nil, "metrics records only runner-owned measurements without an idle-memory placeholder")
    let incompleteMetricsError = try caughtRunnerError("incomplete requested metrics") {
        try MetricsWriter.writeRequired(path: diskRoot.appendingPathComponent("incomplete.json").path, manifestSHA256: String(repeating: "a", count: 64), buildID: MetricsBuilder.runnerBuildID, runID: "r", memoryMiB: 768, observation: SerialObservation(loginPromptMS: nil, records: []))
    }
    try expect(incompleteMetricsError.exitCode == 70 && incompleteMetricsError.description.contains("requested metrics are incomplete"), "requested incomplete metrics fail closed")
    let unwritableMetricsError = try caughtRunnerError("unwritable requested metrics") {
        try MetricsWriter.writeRequired(path: diskRoot.appendingPathComponent("missing/metrics.json").path, manifestSHA256: String(repeating: "a", count: 64), buildID: MetricsBuilder.runnerBuildID, runID: "r", memoryMiB: 768, observation: SerialObservation(loginPromptMS: 10, records: [GuestRecord(kind: "OSQ_READY", json: "{}", milliseconds: 20)]))
    }
    try expect(unwritableMetricsError.exitCode == 70 && unwritableMetricsError.description.contains("cannot write requested metrics"), "requested metrics write failure is typed and fail closed")
    var forced = ShutdownModel()
    try expect(forced.request(canRequestStop: true, trigger: .timeout, atMilliseconds: 1_000) == .requestStop, "forced shutdown request")
    forced.markRequestStopIssued()
    try expect(forced.graceExpired(canStop: true) == .forceStop, "forced shutdown fallback")
    forced.markForcedStopIssued()
    try expect(forced.forcedStopCompleted(atMilliseconds: 6_010) == .finish && forced.evidence.requestStopIssued && forced.evidence.forcedStopIssued && forced.evidence.terminalStopReason == .forcedStop && forced.evidence.shutdownDurationMS == 5_010, "forced shutdown evidence")
    var failed = ShutdownModel()
    try expect(failed.failed(atMilliseconds: 75) == .finish && failed.evidence.trigger == .error && !failed.evidence.requestStopIssued && !failed.evidence.forcedStopIssued && failed.evidence.terminalStopReason == .error && failed.evidence.shutdownDurationMS == 0, "error shutdown evidence")
    var signaled = ShutdownModel()
    try expect(signaled.request(canRequestStop: true, trigger: .signal, atMilliseconds: 200) == .requestStop, "signal shutdown request")
    signaled.markRequestStopIssued()
    try expect(signaled.request(canRequestStop: true, trigger: .signal, atMilliseconds: 201) == .none && signaled.graceExpired(canStop: true) == .forceStop, "signal grace fallback")
    signaled.markForcedStopIssued()
    try expect(signaled.forcedStopCompleted(atMilliseconds: 5_200) == .finish && signaled.evidence.trigger == .signal && signaled.evidence.requestStopIssued && signaled.evidence.forcedStopIssued && signaled.evidence.terminalStopReason == .forcedStop && signaled.evidence.shutdownDurationMS == 5_000, "signal shutdown evidence")
    try expect(SignalExit.code(for: 2) == 130 && SignalExit.code(for: 15) == 143, "signal exit mapping")
    try expect(RunnerError.sshAcknowledgementMismatch.exitCode == 65 && RunnerError.sshAcknowledgementMismatch.description == "OSQ_E_SSH_ACK_MISMATCH" && RunnerError.sshReadyTimeout.exitCode == 75 && RunnerError.sshReadyTimeout.description == "OSQ_E_SSH_READY_TIMEOUT", "SSH exact runtime error semantics")
    try expect(RunnerError.rosettaShareCreationFailed.exitCode == 70 && RunnerError.rosettaShareCreationFailed.description == "OSQ_E_ROSETTA_SHARE_CREATE", "Rosetta share creation exact runtime error semantics")
    print("OSQ Swift unit tests: CLI manifest configuration Rosetta SSH key init-share gate serial cleanup metrics shutdown signals PASS")
} catch { FileHandle.standardError.write(Data(("OSQ Swift unit tests FAIL: \(error)\n").utf8)); exit(1) }
