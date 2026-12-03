import Darwin
import Foundation

public enum DiskMode: String, Sendable { case readOnly = "read-only", disposableFullCopy = "disposable-full-copy" }

public struct RunnerOptions: Equatable, Sendable {
    public var manifestPath = "out/artifacts/0.1.0-dev/artifact-manifest.json"
    public var repositoryPath = "out/repository"
    public var projectSharePath: String?
    public var cpuCount = 2
    public var memoryMiB = 768
    public var diskMode = DiskMode.readOnly
    public var diskName: String?
    public var noninteractive = false
    public var timeoutSeconds: Double?
    public var stopAfterLogin = false
    public var serialLogPath: String?
    public var runReportPath: String?
    public var metricsPath: String?
    public var preflightOnly = false
    public var sshPublicKeyPath: String?
    public var requireSSH = false
    public var rosetta = false
    public var gui = false
    public var stateName: String?
    static let safeNamePattern = "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"

    public init() {}

    public static func parse(_ arguments: [String]) throws -> RunnerOptions {
        var result = RunnerOptions(); var index = 0
        var diskModeWasSpecified = false
        var diskNameWasSpecified = false
        var sshKeyWasSpecified = false
        var cpusWereSpecified = false
        var memoryWasSpecified = false
        func value(_ option: String) throws -> String {
            index += 1
            guard index < arguments.count else { throw RunnerError.usage("missing value for \(option)") }
            return arguments[index]
        }
        while index < arguments.count {
            let option = arguments[index]
            switch option {
            case "--manifest": result.manifestPath = try value(option)
            case "--repository": result.repositoryPath = try value(option)
            case "--project-share": result.projectSharePath = try value(option)
            case "--cpus": guard let v = Int(try value(option)) else { throw RunnerError.usage("invalid --cpus") }; result.cpuCount = v; cpusWereSpecified = true
            case "--memory-mib": guard let v = Int(try value(option)) else { throw RunnerError.usage("invalid --memory-mib") }; result.memoryMiB = v; memoryWasSpecified = true
            case "--disk-mode": guard let v = DiskMode(rawValue: try value(option)) else { throw RunnerError.usage("invalid --disk-mode") }; result.diskMode = v; diskModeWasSpecified = true
            case "--disk-name": result.diskName = try value(option); diskNameWasSpecified = true
            case "--noninteractive": result.noninteractive = true
            case "--timeout-seconds": guard let v = Double(try value(option)), v > 0 else { throw RunnerError.usage("invalid --timeout-seconds") }; result.timeoutSeconds = v
            case "--stop-after-login": result.stopAfterLogin = true
            case "--serial-log": result.serialLogPath = try value(option)
            case "--run-report": result.runReportPath = try value(option)
            case "--metrics": result.metricsPath = try value(option)
            case "--preflight-only": result.preflightOnly = true
            case "--ssh-public-key":
                guard !sshKeyWasSpecified else { throw RunnerError.usage("--ssh-public-key may be specified only once") }
                let path = try value(option)
                guard !path.isEmpty else { throw RunnerError.usage("invalid --ssh-public-key") }
                result.sshPublicKeyPath = path
                sshKeyWasSpecified = true
            case "--require-ssh": result.requireSSH = true
            case "--rosetta": result.rosetta = true
            case "--gui": result.gui = true
            case "--state": result.stateName = try value(option)
            default: throw RunnerError.usage("unknown option: \(option)")
            }
            index += 1
        }
        if result.requireSSH && result.sshPublicKeyPath == nil { throw RunnerError.sshKeyRequired }
        // A desktop with a browser needs far more than the 2 CPU / 768 MiB console default
        // (Firefox was OOM-killed at 2 GiB); scale with the host unless the caller chose.
        if result.gui {
            let host = ProcessInfo.processInfo
            if !cpusWereSpecified { result.cpuCount = max(2, min(8, host.activeProcessorCount / 2)) }
            if !memoryWasSpecified { result.memoryMiB = max(2048, min(8192, Int(host.physicalMemory / 4 / 1_048_576))) }
        }
        // SSH provisioning, Rosetta registration, and the desktop session all write the root disk.
        let writers = [(result.sshPublicKeyPath != nil, "--ssh-public-key"), (result.rosetta, "--rosetta"), (result.gui, "--gui")]
            .filter { $0.0 }.map { $0.1 }
        if !writers.isEmpty {
            let feature = writers.joined(separator: "/")
            if diskModeWasSpecified && result.diskMode == .readOnly {
                throw RunnerError.validation("\(feature) conflicts with explicit read-only disk mode")
            }
            if diskNameWasSpecified {
                throw RunnerError.validation("--disk-name cannot be used with \(feature); the runner creates a unique disposable name")
            }
            result.diskMode = .disposableFullCopy
            let prefix = result.sshPublicKeyPath != nil ? "osq-ssh" : result.rosetta ? "osq-rosetta" : "osq-gui"
            result.diskName = "\(prefix)-\(UUID().uuidString.lowercased())"
        }
        if result.diskMode == .disposableFullCopy {
            guard let name = result.diskName, name.range(of: safeNamePattern, options: .regularExpression) != nil else { throw RunnerError.validation("disposable disk requires a safe --disk-name") }
        } else if result.diskName != nil { throw RunnerError.validation("--disk-name requires disposable-full-copy mode") }
        if let name = result.stateName, name.range(of: safeNamePattern, options: .regularExpression) == nil {
            throw RunnerError.validation("--state requires a safe name")
        }
        return result
    }
}

public enum RosettaHostAvailability: Equatable, Sendable {
    case notSupported
    case notInstalled
    case installed
    case unknown(rawValue: Int)
}

public enum RosettaInstallationPolicy: Equatable, Sendable {
    case never
}

public struct RosettaConfigurationModel: Equatable, Sendable {
    public static let virtioFSTag = "osq-rosetta"
    public static let kernelOptInFlag = "osq.rosetta=1"
    public static let installationPolicy = RosettaInstallationPolicy.never

    public let shareTag: String?
    public let commandLine: String

    public var enabled: Bool { shareTag != nil }

    public static func validated(
        enabled: Bool,
        availability: RosettaHostAvailability,
        commandLine: String,
        validateTag: (String) throws -> Void
    ) throws -> RosettaConfigurationModel {
        let tokens = commandLine.split(separator: " ")
        guard !tokens.contains(where: { $0 == "osq.rosetta" || $0.hasPrefix("osq.rosetta=") }) else {
            throw RunnerError.validation("kernel command line contains reserved Rosetta opt-in")
        }
        guard enabled else { return RosettaConfigurationModel(shareTag: nil, commandLine: commandLine) }

        switch availability {
        case .notSupported:
            throw RunnerError.rosettaNotSupported
        case .notInstalled:
            throw RunnerError.rosettaNotInstalled
        case .unknown(let rawValue):
            throw RunnerError.rosettaAvailabilityUnknown(rawValue)
        case .installed:
            do { try validateTag(virtioFSTag) }
            catch let error as RunnerError { throw error }
            catch { throw RunnerError.validation("invalid Rosetta VirtioFS tag: \(virtioFSTag)") }
            return RosettaConfigurationModel(
                shareTag: virtioFSTag,
                commandLine: commandLine + " " + kernelOptInFlag
            )
        }
    }
}

public final class DisposableDisk: @unchecked Sendable {
    public let url: URL
    private var cleanupRequired: Bool
    public init(base: URL, directory: URL, name: String, fileManager: FileManager = .default) throws {
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        url = directory.appendingPathComponent("\(name).raw")
        guard !fileManager.fileExists(atPath: url.path) else { throw RunnerError.validation("disposable disk already exists: \(url.path)") }
        do {
            try fileManager.copyItem(at: base, to: url)
            cleanupRequired = true
            guard chmod(url.path, S_IRUSR | S_IWUSR) == 0 else {
                throw RunnerError.runtime("cannot make disposable full copy writable")
            }
        } catch {
            try? fileManager.removeItem(at: url)
            throw RunnerError.runtime("cannot create disposable full copy: \(error.localizedDescription)")
        }
    }
    public func cleanup(fileManager: FileManager = .default) throws {
        if cleanupRequired, fileManager.fileExists(atPath: url.path) { try fileManager.removeItem(at: url) }
        cleanupRequired = false
    }
    deinit { if cleanupRequired { try? FileManager.default.removeItem(at: url) } }
}

/// A named persistent disk for the guest's /home. The guest formats it on first
/// use. The sidecar lock gives a clear "in use" error; Virtualization itself also
/// flocks attached disk images for the VM's lifetime, so a second VM cannot attach
/// the same disk even if the sidecar is deleted (the .raw itself must stay unlocked).
public final class StateDisk: @unchecked Sendable {
    public static let sizeBytes: off_t = 16 << 30
    public let url: URL
    private var lockDescriptor: Int32 = -1

    public init(directory: URL, name: String, fileManager: FileManager = .default) throws {
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        url = directory.appendingPathComponent("\(name).raw")
        let lockPath = directory.appendingPathComponent("\(name).lock").path
        let lock = Darwin.open(lockPath, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR)
        guard lock >= 0 else { throw RunnerError.runtime("cannot open state disk lock: \(lockPath)") }
        guard flock(lock, LOCK_EX | LOCK_NB) == 0 else {
            Darwin.close(lock)
            throw RunnerError.validation("state disk is in use by another VM: \(url.path)")
        }
        lockDescriptor = lock
        let disk = Darwin.open(url.path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, S_IRUSR | S_IWUSR)
        var info = stat()
        guard disk >= 0, fstat(disk, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
              info.st_size > 0 || ftruncate(disk, Self.sizeBytes) == 0 else {
            if disk >= 0 { Darwin.close(disk) }
            release()
            throw RunnerError.runtime("cannot create state disk: \(url.path)")
        }
        Darwin.close(disk)
    }

    public func release() {
        if lockDescriptor >= 0 { Darwin.close(lockDescriptor); lockDescriptor = -1 }
    }

    deinit { release() }
}

public enum SignalExit { public static func code(for signal: Int32) -> Int32 { 128 + signal } }

public enum ShutdownTrigger: String, Codable, Equatable, Sendable {
    case loginPrompt
    case timeout
    case signal
    case windowClosed
    case error
}

public enum TerminalStopReason: String, Codable, Equatable, Sendable {
    case guestDidStop
    case forcedStop
    case error
}

public struct ShutdownEvidence: Equatable, Sendable {
    public let trigger: ShutdownTrigger?
    public let requestStopIssued: Bool
    public let forcedStopIssued: Bool
    public let terminalStopReason: TerminalStopReason?
    public let shutdownDurationMS: Int?
}

public enum ShutdownAction: Equatable { case none, requestStop, forceStop, finish }
public struct ShutdownModel: Sendable {
    public enum State: Sendable { case running, gracefulRequested, forceRequested, stopped }
    public private(set) var state: State = .running
    private var trigger: ShutdownTrigger?
    private var requestStopIssued = false
    private var forcedStopIssued = false
    private var terminalStopReason: TerminalStopReason?
    private var shutdownStartedMS: Int?
    private var shutdownDurationMS: Int?

    public var evidence: ShutdownEvidence {
        ShutdownEvidence(
            trigger: trigger,
            requestStopIssued: requestStopIssued,
            forcedStopIssued: forcedStopIssued,
            terminalStopReason: terminalStopReason,
            shutdownDurationMS: shutdownDurationMS
        )
    }

    public init() {}

    public mutating func request(canRequestStop: Bool, trigger: ShutdownTrigger, atMilliseconds: Int) -> ShutdownAction {
        guard state == .running else { return .none }
        state = .gracefulRequested
        self.trigger = trigger
        shutdownStartedMS = max(0, atMilliseconds)
        return canRequestStop ? .requestStop : .forceStop
    }

    public mutating func markRequestStopIssued() {
        guard state == .gracefulRequested else { return }
        requestStopIssued = true
    }

    public mutating func graceExpired(canStop: Bool) -> ShutdownAction {
        guard state == .gracefulRequested else { return .none }
        state = .forceRequested
        return canStop ? .forceStop : .none
    }

    public mutating func markForcedStopIssued() {
        guard state == .forceRequested else { return }
        forcedStopIssued = true
    }

    public mutating func guestDidStop(atMilliseconds: Int) -> ShutdownAction {
        finish(reason: .guestDidStop, atMilliseconds: atMilliseconds)
    }

    public mutating func forcedStopCompleted(atMilliseconds: Int) -> ShutdownAction {
        finish(reason: .forcedStop, atMilliseconds: atMilliseconds)
    }

    public mutating func failed(atMilliseconds: Int) -> ShutdownAction {
        if shutdownStartedMS == nil {
            trigger = .error
            shutdownStartedMS = max(0, atMilliseconds)
        }
        return finish(reason: .error, atMilliseconds: atMilliseconds)
    }

    private mutating func finish(reason: TerminalStopReason, atMilliseconds: Int) -> ShutdownAction {
        guard state != .stopped else { return .none }
        state = .stopped
        terminalStopReason = reason
        shutdownDurationMS = max(0, atMilliseconds - (shutdownStartedMS ?? atMilliseconds))
        return .finish
    }
}
