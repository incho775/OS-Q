@preconcurrency import Virtualization
import AppKit
import Darwin
import Foundation

public struct VMConfigurationModel: Equatable, Sendable {
    public let cpuCount: Int
    public let memoryBytes: UInt64
    public let diskReadOnly: Bool
    public let repositoryReadOnly: Bool
    public let hasNAT: Bool
    public let entropyDeviceCount: Int
    public let balloonDeviceCount: Int
    public let commandLine: String
    public let directoryShareTags: [String]
    public let rosettaShareTag: String?
    public let graphics: Bool
    public let stateDisk: Bool

    public static func validated(
        options: RunnerOptions,
        commandLine: String,
        repositoryShareTag: String = "osq-repo",
        rosettaAvailability: RosettaHostAvailability = .notSupported,
        displayScale: Int = 1,
        validateVirtioFSTag: (String) throws -> Void = { _ in }
    ) throws -> VMConfigurationModel {
        guard options.memoryMiB > 0, options.memoryMiB <= Int(UInt64.max / 1_048_576) else { throw RunnerError.validation("memory value is invalid") }
        let memory = UInt64(options.memoryMiB) * 1_048_576
        guard options.cpuCount >= VZVirtualMachineConfiguration.minimumAllowedCPUCount,
              options.cpuCount <= VZVirtualMachineConfiguration.maximumAllowedCPUCount else {
            throw RunnerError.validation("CPU count outside Virtualization host bounds")
        }
        guard memory >= VZVirtualMachineConfiguration.minimumAllowedMemorySize,
              memory <= VZVirtualMachineConfiguration.maximumAllowedMemorySize else {
            throw RunnerError.validation("memory outside Virtualization host bounds")
        }
        let tokens = commandLine.split(separator: " ")
        guard !tokens.contains(where: { $0.hasPrefix("systemd.unit=") || $0.hasPrefix("systemd.mount-extra=") || $0.hasPrefix("osq.display_scale=") || $0.hasPrefix("osq.tz=") }) else {
            throw RunnerError.validation("kernel command line contains a runner-reserved token")
        }
        var directBootCommandLine = tokens.contains(where: { $0.hasPrefix("init=") }) ? commandLine : commandLine + " init=/usr/lib/systemd/systemd"
        // Without a display LightDM has nothing to drive, so headless runs boot the console target.
        if !options.gui { directBootCommandLine += " systemd.unit=multi-user.target" }
        // The view hands the guest native pixels; tell the session the host's backing
        // scale so a Retina window is not drawn at half size.
        if options.gui { directBootCommandLine += " osq.display_scale=\(max(1, displayScale))" }
        // The desktop clock follows the host's time zone (the guest itself stays on UTC).
        if options.gui, TimeZone.current.identifier.range(of: "^[A-Za-z0-9_+/-]+$", options: .regularExpression) != nil {
            directBootCommandLine += " osq.tz=\(TimeZone.current.identifier)"
        }
        if options.projectSharePath != nil { directBootCommandLine += " systemd.mount-extra=osq-project:/run/osq/project:virtiofs:ro,nosuid,nodev" }
        // The /home mount exists only when the disk does: a static home.mount would be
        // pulled by every login's RequiresMountsFor= and stall on a missing /dev/vdb.
        if options.stateName != nil { directBootCommandLine += " systemd.mount-extra=/dev/vdb:/home:ext4:nodev,nosuid,x-systemd.requires=osq-state.service" }
        let rosetta = try RosettaConfigurationModel.validated(
            enabled: options.rosetta,
            availability: rosettaAvailability,
            commandLine: directBootCommandLine,
            validateTag: validateVirtioFSTag
        )
        var shareTags = [repositoryShareTag]
        if options.projectSharePath != nil { shareTags.append("osq-project") }
        if options.sshPublicKeyPath != nil { shareTags.append("osq-init") }
        if let tag = rosetta.shareTag { shareTags.append(tag) }
        guard Set(shareTags).count == shareTags.count else { throw RunnerError.validation("duplicate VirtioFS tag") }
        return VMConfigurationModel(
            cpuCount: options.cpuCount,
            memoryBytes: memory,
            diskReadOnly: options.diskMode == .readOnly,
            repositoryReadOnly: true,
            hasNAT: true,
            entropyDeviceCount: 1,
            balloonDeviceCount: 1,
            commandLine: rosetta.commandLine,
            directoryShareTags: shareTags,
            rosettaShareTag: rosetta.shareTag,
            graphics: options.gui,
            stateDisk: options.stateName != nil
        )
    }
}

public final class SerialReadBarrier: @unchecked Sendable {
    private let condition = NSCondition()
    private var acceptingReads = true
    private var activeReads = 0
    private var pending: [Data] = []

    public init() {}

    public func beginRead() -> Bool {
        condition.lock()
        defer { condition.unlock() }
        guard acceptingReads else { return false }
        activeReads += 1
        return true
    }

    @discardableResult
    public func finishRead(_ data: Data) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        precondition(activeReads > 0, "finishRead requires a matching beginRead")
        if !data.isEmpty { pending.append(data) }
        activeReads -= 1
        condition.broadcast()
        return acceptingReads && !data.isEmpty
    }

    public func drain() -> [Data] {
        condition.lock()
        defer { condition.unlock() }
        let drained = pending
        pending.removeAll(keepingCapacity: true)
        return drained
    }

    public func finishAndDrain() -> [Data] {
        condition.lock()
        acceptingReads = false
        while activeReads > 0 { condition.wait() }
        let drained = pending
        pending.removeAll(keepingCapacity: false)
        condition.unlock()
        return drained
    }
}

public enum EvidenceWriter {
    public static let serialLogOpenFlags: Int32 = O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK

    public static func openRequestedSerialLog(path: String) throws -> FileHandle {
        guard !path.isEmpty else { throw serialLogError(path) }
        var existingInfo = stat()
        if lstat(path, &existingInfo) == 0 {
            guard (existingInfo.st_mode & S_IFMT) == S_IFREG else { throw serialLogError(path) }
        } else if errno != ENOENT {
            throw serialLogError(path)
        }
        let descriptor = Darwin.open(
            path,
            serialLogOpenFlags,
            S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH
        )
        guard descriptor >= 0 else { throw serialLogError(path) }
        var fileInfo = stat()
        guard fstat(descriptor, &fileInfo) == 0, (fileInfo.st_mode & S_IFMT) == S_IFREG else {
            Darwin.close(descriptor)
            throw serialLogError(path)
        }
        let descriptorFlags = fcntl(descriptor, F_GETFL)
        guard descriptorFlags >= 0, fcntl(descriptor, F_SETFL, descriptorFlags & ~O_NONBLOCK) == 0 else {
            Darwin.close(descriptor)
            throw serialLogError(path)
        }
        return FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    }

    public static func writeRequestedSerialData(
        _ data: Data,
        to handle: FileHandle,
        path: String,
        writer: (FileHandle, Data) throws -> Void = { handle, data in try handle.write(contentsOf: data) }
    ) throws {
        do { try writer(handle, data) }
        catch { throw RunnerError.runtime("cannot write requested serial log: \(path)") }
    }

    public static func closeRequestedSerialLog(
        _ handle: FileHandle,
        path: String,
        closer: (FileHandle) throws -> Void = { handle in try handle.close() }
    ) throws {
        do { try closer(handle) }
        catch { throw RunnerError.runtime("cannot close requested serial log: \(path)") }
    }

    public static func validateRequestedRunReportDestination(path: String) throws {
        guard !path.isEmpty else { throw runReportError(path) }
        var fileInfo = stat()
        if lstat(path, &fileInfo) == 0 {
            guard (fileInfo.st_mode & S_IFMT) == S_IFREG else { throw runReportError(path) }
        } else if errno != ENOENT {
            throw runReportError(path)
        }
        let destination = URL(fileURLWithPath: path)
        let probe = destination.deletingLastPathComponent().appendingPathComponent(".osq-run-report-probe-\(UUID().uuidString)")
        do {
            try Data().write(to: probe, options: .atomic)
            try FileManager.default.removeItem(at: probe)
        } catch {
            try? FileManager.default.removeItem(at: probe)
            throw runReportError(path)
        }
    }

    public static func writeRequestedRunReport(path: String, report: RunObservationReport) throws {
        try validateRequestedRunReportDestination(path: path)
        do {
            let data = try JSONEncoder.pretty.encode(report)
            try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        } catch {
            throw runReportError(path)
        }
    }

    private static func serialLogError(_ path: String) -> RunnerError {
        RunnerError.runtime("cannot open requested serial log: \(path)")
    }

    private static func runReportError(_ path: String) -> RunnerError {
        RunnerError.runtime("cannot write requested run report: \(path)")
    }
}

@MainActor
public final class VirtualMachineRunner: NSObject {
    private let options: RunnerOptions
    private let validated: ValidatedManifest
    private let repositoryRoot: URL
    private let injectedRosettaAvailability: RosettaHostAvailability?
    private let outputPipe = Pipe()
    private let parser = SerialParser()
    private let serialReads = SerialReadBarrier()
    private var vm: VZVirtualMachine?
    private var runtimeResources: RuntimeResourceOwner?
    private var sshGate = SSHGateModel(mode: .disabled)
    private var signalSources: [DispatchSourceSignal] = []
    private var timeoutTimer: DispatchSourceTimer?
    private var sshReadyTimer: DispatchSourceTimer?
    private var graceTimer: DispatchSourceTimer?
    private var shutdown = ShutdownModel()
    private var requestedExitCode: Int32 = 0
    private var finished = false
    private var typedSSHFailureRequested = false
    private let runID = UUID().uuidString.lowercased()
    private let lifecycleStartedAt = ContinuousClock.now
    private var serialLog: FileHandle?
    private var window: NSWindow?

    public init(
        options: RunnerOptions,
        validated: ValidatedManifest,
        repositoryRoot: URL,
        rosettaAvailability: RosettaHostAvailability? = nil
    ) {
        self.options = options
        self.validated = validated
        self.repositoryRoot = repositoryRoot
        injectedRosettaAvailability = rosettaAvailability
    }

    public func run() throws -> Int32 {
        defer { try? serialLog?.close() }
        let model = try makeConfigurationModel()
        let resources = try prepareRuntimeResources()
        runtimeResources = resources
        defer { try? resources.cleanup() }
        let configuration = try makeConfiguration(resources: resources, model: model)
        do { try configuration.validate() }
        catch { throw RunnerError.validation("Virtualization configuration rejected: \(error.localizedDescription)") }
        vm = VZVirtualMachine(configuration: configuration)
        vm?.delegate = self
        if model.graphics, let vm { openWindow(for: vm) }
        try configureOutput()
        configureSignals()
        if let seconds = options.timeoutSeconds { configureTimeout(seconds) }
        vm?.start { [weak self] result in
            switch result {
            case .success: self?.virtualMachineDidStart()
            case .failure(let error): self?.fail("start failed: \(error.localizedDescription)")
            }
        }
        while !finished {
            if model.graphics {
                autoreleasepool {
                    if let event = NSApp.nextEvent(matching: .any, until: Date(timeIntervalSinceNow: 0.1), inMode: .default, dequeue: true) {
                        NSApp.sendEvent(event)
                    }
                }
            } else {
                RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.1))
            }
        }
        window?.close()
        outputPipe.fileHandleForReading.readabilityHandler = nil
        timeoutTimer?.cancel(); sshReadyTimer?.cancel(); graceTimer?.cancel(); signalSources.forEach { $0.cancel() }
        try finishSerialOutput()
        try closeSerialLog()
        try resources.cleanup()
        try writeRunReport()
        try writeMetricsIfRequested()
        return requestedExitCode
    }

    private func prepareRuntimeResources() throws -> RuntimeResourceOwner {
        let resources = RuntimeResourceOwner()
        do {
            if let keyPath = options.sshPublicKeyPath {
                let keyURL = URL(fileURLWithPath: keyPath, relativeTo: repositoryRoot).standardizedFileURL
                let publicKey = try PublicKeyRecord(contentsOf: keyURL)
                let initShare = try InitShare(publicKey: publicKey)
                resources.attach(initShare: initShare)
                sshGate = SSHGateModel(
                    mode: options.requireSSH ? .required : .optional,
                    expectedNonce: initShare.nonce,
                    expectedFingerprint: initShare.fingerprint
                )
            }
            if let name = options.stateName {
                let directory = repositoryRoot.appendingPathComponent("out/vm/state", isDirectory: true)
                resources.attach(stateDisk: try StateDisk(directory: directory, name: name))
            }
            if options.diskMode == .disposableFullCopy {
                let directory = repositoryRoot.appendingPathComponent("out/vm/disposable", isDirectory: true)
                let copy = try DisposableDisk(base: validated.baseDiskURL, directory: directory, name: options.diskName!)
                resources.attach(disposableDisk: copy)
            }
            return resources
        } catch {
            try? resources.cleanup()
            throw error
        }
    }

    private func makeConfigurationModel() throws -> VMConfigurationModel {
        let availability = injectedRosettaAvailability ?? (options.rosetta ? Self.hostRosettaAvailability() : .notSupported)
        return try VMConfigurationModel.validated(
            options: options,
            commandLine: validated.manifest.kernelCommandLine,
            repositoryShareTag: validated.manifest.repositoryShare.tag,
            rosettaAvailability: availability,
            displayScale: options.gui ? Int((NSScreen.main?.backingScaleFactor ?? 1).rounded()) : 1,
            validateVirtioFSTag: { tag in
                do { try VZVirtioFileSystemDeviceConfiguration.validateTag(tag) }
                catch { throw RunnerError.validation("invalid Rosetta VirtioFS tag: \(tag)") }
            }
        )
    }

    private static func hostRosettaAvailability() -> RosettaHostAvailability {
        let availability = VZLinuxRosettaDirectoryShare.availability
        switch availability {
        case .notSupported:
            return .notSupported
        case .notInstalled:
            return .notInstalled
        case .installed:
            return .installed
        @unknown default:
            return .unknown(rawValue: availability.rawValue)
        }
    }

    private func makeConfiguration(resources: RuntimeResourceOwner, model: VMConfigurationModel) throws -> VZVirtualMachineConfiguration {
        let config = VZVirtualMachineConfiguration()
        config.platform = VZGenericPlatformConfiguration()
        let boot = VZLinuxBootLoader(kernelURL: validated.kernelURL)
        boot.initialRamdiskURL = validated.initramfsURL
        boot.commandLine = model.commandLine
        config.bootLoader = boot
        config.cpuCount = model.cpuCount
        config.memorySize = model.memoryBytes

        let input: FileHandle? = options.noninteractive ? FileHandle(forReadingAtPath: "/dev/null") : .standardInput
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        serial.attachment = VZFileHandleSerialPortAttachment(fileHandleForReading: input, fileHandleForWriting: outputPipe.fileHandleForWriting)
        config.serialPorts = [serial]

        let diskURL = resources.disposableDisk?.url ?? validated.baseDiskURL
        let attachment = try VZDiskImageStorageDeviceAttachment(url: diskURL, readOnly: model.diskReadOnly)
        var storage = [VZVirtioBlockDeviceConfiguration(attachment: attachment)]
        if let state = resources.stateDisk {
            storage.append(VZVirtioBlockDeviceConfiguration(attachment: try VZDiskImageStorageDeviceAttachment(url: state.url, readOnly: false)))
        }
        config.storageDevices = storage
        if model.graphics {
            let graphics = VZVirtioGraphicsDeviceConfiguration()
            graphics.scanouts = [VZVirtioGraphicsScanoutConfiguration(widthInPixels: 1280, heightInPixels: 800)]
            config.graphicsDevices = [graphics]
            config.keyboards = [VZUSBKeyboardConfiguration()]
            config.pointingDevices = [VZUSBScreenCoordinatePointingDeviceConfiguration()]
            // Desktop audio out through the host's default device; no input stream, so no microphone access.
            let sound = VZVirtioSoundDeviceConfiguration()
            let output = VZVirtioSoundDeviceOutputStreamConfiguration()
            output.sink = VZHostAudioOutputStreamSink()
            sound.streams = [output]
            config.audioDevices = [sound]
            // Clipboard sharing with the host through the guest's spice-vdagent.
            let agentPort = VZVirtioConsolePortConfiguration()
            agentPort.name = VZSpiceAgentPortAttachment.spiceAgentPortName
            agentPort.attachment = VZSpiceAgentPortAttachment()
            let agentConsole = VZVirtioConsoleDeviceConfiguration()
            agentConsole.ports[0] = agentPort
            config.consoleDevices = [agentConsole]
        }

        let network = VZVirtioNetworkDeviceConfiguration(); network.attachment = VZNATNetworkDeviceAttachment(); config.networkDevices = [network]
        config.entropyDevices = [VZVirtioEntropyDeviceConfiguration()]
        config.memoryBalloonDevices = [VZVirtioTraditionalMemoryBalloonDeviceConfiguration()]

        var shares: [VZDirectorySharingDeviceConfiguration] = []
        shares.append(try share(tag: validated.manifest.repositoryShare.tag, url: URL(fileURLWithPath: options.repositoryPath, relativeTo: repositoryRoot).standardizedFileURL))
        if let path = options.projectSharePath { shares.append(try share(tag: "osq-project", url: URL(fileURLWithPath: path, relativeTo: repositoryRoot).standardizedFileURL)) }
        if let initShare = resources.initShare { shares.append(try share(tag: "osq-init", url: initShare.directoryURL)) }
        if let tag = model.rosettaShareTag {
            let device = VZVirtioFileSystemDeviceConfiguration(tag: tag)
            do { device.share = try VZLinuxRosettaDirectoryShare() }
            catch { throw RunnerError.rosettaShareCreationFailed }
            shares.append(device)
        }
        guard shares.compactMap({ ($0 as? VZVirtioFileSystemDeviceConfiguration)?.tag }) == model.directoryShareTags else {
            throw RunnerError.validation("VirtioFS share plan mismatch")
        }
        config.directorySharingDevices = shares
        return config
    }

    private func share(tag: String, url: URL) throws -> VZVirtioFileSystemDeviceConfiguration {
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue else { throw RunnerError.validation("share directory is missing: \(url.path)") }
        do { try VZVirtioFileSystemDeviceConfiguration.validateTag(tag) }
        catch { throw RunnerError.validation("invalid VirtioFS tag: \(tag)") }
        let device = VZVirtioFileSystemDeviceConfiguration(tag: tag)
        device.share = VZSingleDirectoryShare(directory: VZSharedDirectory(url: url, readOnly: true))
        return device
    }

    private func openWindow(for vm: VZVirtualMachine) {
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        app.delegate = self
        app.finishLaunching()
        let view = WheelScalingMachineView()
        view.virtualMachine = vm
        view.capturesSystemKeys = true
        if #available(macOS 14.0, *) { view.automaticallyReconfiguresDisplay = true }
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1280, height: 800),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered, defer: false
        )
        window.title = "OS-Q"
        window.contentView = view
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.center()
        window.makeKeyAndOrderFront(nil)
        window.makeFirstResponder(view)
        app.activate(ignoringOtherApps: true)
        self.window = window
    }

    private func configureOutput() throws {
        if let path = options.runReportPath {
            try EvidenceWriter.validateRequestedRunReportDestination(path: path)
        }
        if let path = options.serialLogPath {
            serialLog = try EvidenceWriter.openRequestedSerialLog(path: path)
        }
        parser.onLoginPrompt = { [weak self] in if self?.options.stopAfterLogin == true { self?.beginShutdown(exitCode: 0, trigger: .loginPrompt) } }
        parser.onStructuredEvent = { [weak self] result in self?.consumeStructuredEvent(result) }
        outputPipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            guard let self, self.serialReads.beginRead() else { return }
            let data = handle.availableData
            if self.serialReads.finishRead(data) {
                DispatchQueue.main.async { [weak self] in self?.drainScheduledSerialOutput() }
            }
        }
    }

    private func drainScheduledSerialOutput() {
        do { try consumeSerialChunks(serialReads.drain()) }
        catch { beginEvidenceFailure("cannot write requested serial log: \(options.serialLogPath ?? "")") }
    }

    private func finishSerialOutput() throws {
        var chunks = serialReads.finishAndDrain()
        chunks.append(contentsOf: try readAvailableSerialRemainder())
        try consumeSerialChunks(chunks)
    }

    private func consumeSerialChunks(_ chunks: [Data]) throws {
        for data in chunks where !data.isEmpty {
            FileHandle.standardOutput.write(data)
            if let serialLog, let path = options.serialLogPath {
                try EvidenceWriter.writeRequestedSerialData(data, to: serialLog, path: path)
            }
            parser.consume(data)
        }
    }

    private func readAvailableSerialRemainder() throws -> [Data] {
        let descriptor = outputPipe.fileHandleForReading.fileDescriptor
        let originalFlags = fcntl(descriptor, F_GETFL)
        guard originalFlags >= 0, fcntl(descriptor, F_SETFL, originalFlags | O_NONBLOCK) == 0 else {
            throw RunnerError.runtime("cannot drain VM serial output")
        }
        defer { _ = fcntl(descriptor, F_SETFL, originalFlags) }
        var chunks: [Data] = []
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = Darwin.read(descriptor, &buffer, buffer.count)
            if count > 0 {
                chunks.append(Data(buffer.prefix(Int(count))))
            } else if count == 0 || errno == EAGAIN || errno == EWOULDBLOCK {
                break
            } else if errno != EINTR {
                throw RunnerError.runtime("cannot drain VM serial output")
            }
        }
        return chunks
    }

    private func closeSerialLog() throws {
        guard let serialLog else { return }
        try EvidenceWriter.closeRequestedSerialLog(serialLog, path: options.serialLogPath ?? "")
        self.serialLog = nil
    }

    private func configureSignals() {
        for number in [SIGINT, SIGTERM] {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
            source.setEventHandler { [weak self] in self?.beginShutdown(exitCode: SignalExit.code(for: number), trigger: .signal) }
            source.resume(); signalSources.append(source)
        }
    }

    private func configureTimeout(_ seconds: Double) {
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + seconds)
        timer.setEventHandler { [weak self] in self?.beginShutdown(exitCode: 124, trigger: .timeout) }
        timer.resume(); timeoutTimer = timer
    }

    private func virtualMachineDidStart() {
        guard options.requireSSH, sshGate.status != .open, !finished else { return }
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now() + SSHGateModel.requiredTimeoutSeconds)
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            if case .fail(let error) = self.sshGate.timedOut() { self.beginSSHFailure(error) }
        }
        timer.resume()
        sshReadyTimer = timer
    }

    private func consumeStructuredEvent(_ result: Result<StructuredSerialEvent, SerialParseFailure>) {
        switch sshGate.handle(result) {
        case .none:
            return
        case .opened:
            sshReadyTimer?.cancel()
            sshReadyTimer = nil
        case .fail(let error):
            beginSSHFailure(error)
        }
    }

    private func beginSSHFailure(_ error: RunnerError) {
        guard !finished, shutdown.state == .running else { return }
        typedSSHFailureRequested = true
        FileHandle.standardError.write(Data((error.description + "\n").utf8))
        beginShutdown(exitCode: error.exitCode, trigger: .error)
    }

    private func beginEvidenceFailure(_ message: String) {
        guard !finished else { return }
        FileHandle.standardError.write(Data(("OSQ_E_VM: \(message)\n").utf8))
        requestedExitCode = 70
        if shutdown.state == .running {
            beginShutdown(exitCode: 70, trigger: .error)
        }
    }

    private func beginShutdown(exitCode: Int32, trigger: ShutdownTrigger) {
        guard !finished, let vm else { return }
        let action = shutdown.request(canRequestStop: vm.canRequestStop, trigger: trigger, atMilliseconds: monotonicMilliseconds())
        guard action != .none else { return }
        requestedExitCode = exitCode
        timeoutTimer?.cancel()
        sshReadyTimer?.cancel()
        if action == .forceStop { forceStop(); return }
        do {
            try vm.requestStop()
            shutdown.markRequestStopIssued()
        } catch {
            forceStop()
            return
        }
        // A persistent /home needs time to flush and unmount; disposable roots do not.
        let grace: Double = runtimeResources?.stateDisk != nil ? 60 : 5
        let timer = DispatchSource.makeTimerSource(queue: .main); timer.schedule(deadline: .now() + grace)
        timer.setEventHandler { [weak self] in self?.forceStop() }; timer.resume(); graceTimer = timer
    }

    private func forceStop() {
        guard !finished, let vm else { return }
        guard shutdown.state == .gracefulRequested else { return }
        guard shutdown.graceExpired(canStop: vm.canStop) == .forceStop else {
            fail("forced stop unavailable")
            return
        }
        shutdown.markForcedStopIssued()
        vm.stop { [weak self] error in
            guard let self, !self.finished else { return }
            if let error { self.fail("forced stop failed: \(error.localizedDescription)") }
            else { _ = self.shutdown.forcedStopCompleted(atMilliseconds: self.monotonicMilliseconds()); self.finished = true }
        }
    }
    private func fail(_ message: String) {
        guard !finished else { return }
        if shutdown.state == .running {
            FileHandle.standardError.write(Data(("OSQ_E_VM: \(message)\n").utf8))
            requestedExitCode = 70
        } else if !typedSSHFailureRequested {
            FileHandle.standardError.write(Data(("OSQ_E_VM: \(message)\n").utf8))
        }
        _ = shutdown.failed(atMilliseconds: monotonicMilliseconds())
        finished = true
    }
    private func monotonicMilliseconds() -> Int {
        let components = lifecycleStartedAt.duration(to: .now).components
        return Int(components.seconds * 1_000) + Int(components.attoseconds / 1_000_000_000_000_000)
    }
    private func writeMetricsIfRequested() throws {
        guard let path = options.metricsPath else { return }
        try MetricsWriter.writeRequired(
            path: path,
            manifestSHA256: validated.manifestSHA256,
            buildID: MetricsBuilder.runnerBuildID,
            runID: runID,
            memoryMiB: options.memoryMiB,
            observation: parser.observation
        )
    }
    private func writeRunReport() throws {
        guard let path = options.runReportPath else { return }
        try EvidenceWriter.writeRequestedRunReport(
            path: path,
            report: RunObservationReport(runID: runID, observation: parser.observation, shutdown: shutdown.evidence)
        )
    }
}

extension VirtualMachineRunner: @MainActor VZVirtualMachineDelegate {
    public func guestDidStop(_ virtualMachine: VZVirtualMachine) {
        if options.requireSSH, shutdown.state == .running, case .fail(let error) = sshGate.timedOut() {
            typedSSHFailureRequested = true
            requestedExitCode = error.exitCode
            FileHandle.standardError.write(Data((error.description + "\n").utf8))
        }
        _ = shutdown.guestDidStop(atMilliseconds: monotonicMilliseconds())
        finished = true
    }
    public func virtualMachine(_ virtualMachine: VZVirtualMachine, didStopWithError error: any Error) { fail("guest stopped with error: \(error.localizedDescription)") }
}

/// Mouse wheels report coarse line deltas, which the virtual pointer forwards as a
/// near-zero scroll; trackpads report pixels and already work. Resend wheel steps as
/// pixel scrolls so one click moves the guest about one Linux wheel notch.
final class WheelScalingMachineView: VZVirtualMachineView {
    static let pixelsPerWheelLine = 120.0  // calibration: guest scroll per wheel click

    override func scrollWheel(with event: NSEvent) {
        func pixels(_ lines: CGFloat) -> Int32 {
            lines == 0 ? 0 : Int32((lines < 0 ? -1 : 1) * max(1, abs(lines)) * Self.pixelsPerWheelLine)
        }
        guard !event.hasPreciseScrollingDeltas,
              let scaled = CGEvent(scrollWheelEvent2Source: nil, units: .pixel, wheelCount: 2,
                                   wheel1: pixels(event.scrollingDeltaY), wheel2: pixels(event.scrollingDeltaX), wheel3: 0)
        else { return super.scrollWheel(with: event) }
        if let location = event.cgEvent?.location { scaled.location = location }
        super.scrollWheel(with: NSEvent(cgEvent: scaled) ?? event)
    }
}

extension VirtualMachineRunner: @MainActor NSApplicationDelegate {
    /// Quit from the Dock or a macOS logout powers the guest off instead of exiting mid-write.
    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        beginShutdown(exitCode: 0, trigger: .windowClosed)
        return .terminateCancel
    }
}

extension VirtualMachineRunner: @MainActor NSWindowDelegate {
    /// Closing the window asks the guest to power off, like the host power button.
    public func windowShouldClose(_ sender: NSWindow) -> Bool {
        beginShutdown(exitCode: 0, trigger: .windowClosed)
        return false
    }
}

extension JSONEncoder {
    static var pretty: JSONEncoder { let encoder = JSONEncoder(); encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]; return encoder }
}
