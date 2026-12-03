import CryptoKit
import Darwin
import Foundation

public enum RunnerError: Error, CustomStringConvertible, Equatable {
    case usage(String)
    case validation(String)
    case unsupported(String)
    case runtime(String)
    case sshKeyRequired
    case sshAcknowledgementMismatch
    case sshReadyTimeout
    case rosettaNotSupported
    case rosettaNotInstalled
    case rosettaAvailabilityUnknown(Int)
    case rosettaShareCreationFailed

    public var description: String {
        switch self {
        case .usage(let message): "OSQ_E_USAGE: \(message)"
        case .validation(let message): "OSQ_E_VALIDATION: \(message)"
        case .unsupported(let message): "OSQ_E_NOT_ENABLED: \(message)"
        case .runtime(let message): "OSQ_E_VM: \(message)"
        case .sshKeyRequired: "OSQ_E_SSH_KEY_REQUIRED"
        case .sshAcknowledgementMismatch: "OSQ_E_SSH_ACK_MISMATCH"
        case .sshReadyTimeout: "OSQ_E_SSH_READY_TIMEOUT"
        case .rosettaNotSupported: "OSQ_E_ROSETTA_NOT_SUPPORTED"
        case .rosettaNotInstalled: "OSQ_E_ROSETTA_NOT_INSTALLED"
        case .rosettaAvailabilityUnknown(let rawValue): "OSQ_E_ROSETTA_AVAILABILITY_UNKNOWN: raw=\(rawValue)"
        case .rosettaShareCreationFailed: "OSQ_E_ROSETTA_SHARE_CREATE"
        }
    }

    public var exitCode: Int32 {
        switch self {
        case .usage: 64
        case .validation: 65
        case .unsupported: 78
        case .runtime: 70
        case .sshKeyRequired: 64
        case .sshAcknowledgementMismatch: 65
        case .sshReadyTimeout: 75
        case .rosettaNotSupported, .rosettaNotInstalled, .rosettaAvailabilityUnknown: 78
        case .rosettaShareCreationFailed: 70
        }
    }
}

public struct Artifact: Codable, Equatable, Sendable {
    public let path: String
    public let bytes: Int64
    public let sha256: String
}

public struct ArtifactSet: Codable, Equatable, Sendable {
    public let kernel: Artifact
    public let initramfs: Artifact
    public let baseDisk: Artifact
    enum CodingKeys: String, CodingKey { case kernel, initramfs, baseDisk = "base_disk" }
}

public struct RepositoryShare: Codable, Equatable, Sendable {
    public let tag: String
    public let mountPath: String
    public let aptSource: String
    public let readOnly: Bool
    enum CodingKeys: String, CodingKey { case tag, mountPath = "mount_path", aptSource = "apt_source", readOnly = "read_only" }
}

public struct BaseDiskPolicy: Codable, Equatable, Sendable {
    public let finalizedMode: String
    public let statefulBootMode: String
    enum CodingKeys: String, CodingKey { case finalizedMode = "finalized_mode", statefulBootMode = "stateful_boot_mode" }
}

public struct ArtifactManifest: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let product: String
    public let version: String
    public let architecture: String
    public let artifacts: ArtifactSet
    public let kernelCommandLine: String
    public let repositoryShare: RepositoryShare
    public let baseDiskPolicy: BaseDiskPolicy
    public let buildInputSetSHA256: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version", product, version, architecture, artifacts
        case kernelCommandLine = "kernel_command_line", repositoryShare = "repository_share"
        case baseDiskPolicy = "base_disk_policy", buildInputSetSHA256 = "build_input_set_sha256"
    }
}

public struct ValidatedManifest: Sendable {
    public let manifest: ArtifactManifest
    public let manifestURL: URL
    public let manifestSHA256: String
    public let kernelURL: URL
    public let initramfsURL: URL
    public let baseDiskURL: URL
}

public enum ManifestLoader {
    public static func load(url: URL, repositoryRoot: URL) throws -> ValidatedManifest {
        let data: Data
        do { data = try Data(contentsOf: url) }
        catch { throw RunnerError.validation("cannot read manifest: \(url.path)") }
        do { try rejectUnknownFields(data) }
        catch let error as RunnerError { throw error }
        catch { throw RunnerError.validation("invalid artifact-manifest v1 JSON") }
        let manifest: ArtifactManifest
        do { manifest = try JSONDecoder().decode(ArtifactManifest.self, from: data) }
        catch { throw RunnerError.validation("invalid artifact-manifest v1 JSON: \(error.localizedDescription)") }
        guard manifest.schemaVersion == 1 else { throw RunnerError.validation("schema_version must be 1") }
        guard manifest.product == "OS-Q", !manifest.version.isEmpty else { throw RunnerError.validation("manifest identity must be product OS-Q with a version") }
        guard manifest.architecture == "arm64" else { throw RunnerError.validation("architecture must be arm64") }
        guard manifest.kernelCommandLine.contains("console=hvc0"), manifest.kernelCommandLine.contains("root=/dev/vda"), !manifest.kernelCommandLine.contains("\n") else {
            throw RunnerError.validation("kernel_command_line must direct root to /dev/vda and console to hvc0")
        }
        guard manifest.repositoryShare == RepositoryShare(tag: "osq-repo", mountPath: "/run/osq/repo", aptSource: "file:/run/osq/repo", readOnly: true) else {
            throw RunnerError.validation("repository_share contract mismatch")
        }
        guard manifest.baseDiskPolicy == BaseDiskPolicy(finalizedMode: "read-only", statefulBootMode: "named-disposable-full-copy") else {
            throw RunnerError.validation("base_disk_policy contract mismatch")
        }
        guard manifest.buildInputSetSHA256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { throw RunnerError.validation("invalid build_input_set_sha256") }

        let artifacts = [manifest.artifacts.kernel, manifest.artifacts.initramfs, manifest.artifacts.baseDisk]
        var urls: [URL] = []
        for artifact in artifacts {
            guard artifact.path.range(of: "^out/artifacts/[^/]+/[^/]+$", options: .regularExpression) != nil, artifact.bytes > 0, artifact.sha256.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else {
                throw RunnerError.validation("invalid artifact record: \(artifact.path)")
            }
            let candidate = repositoryRoot.appendingPathComponent(artifact.path).standardizedFileURL
            let rootPath = repositoryRoot.standardizedFileURL.path + "/"
            guard candidate.path.hasPrefix(rootPath) else { throw RunnerError.validation("artifact escapes repository root: \(artifact.path)") }
            let values: URLResourceValues
            do { values = try candidate.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]) }
            catch { throw RunnerError.validation("artifact is missing or unreadable: \(artifact.path)") }
            guard values.isRegularFile == true, values.isSymbolicLink != true, Int64(values.fileSize ?? -1) == artifact.bytes else {
                throw RunnerError.validation("artifact size mismatch: \(artifact.path)")
            }
            if artifact == manifest.artifacts.baseDisk {
                var fileInfo = stat()
                guard lstat(candidate.path, &fileInfo) == 0,
                      (fileInfo.st_mode & S_IFMT) == S_IFREG,
                      (fileInfo.st_mode & 0o7777) == 0o444 else {
                    throw RunnerError.validation("base disk must be a regular non-symlink file with mode 0444")
                }
            }
            let digest = try sha256(candidate)
            guard digest == artifact.sha256 else { throw RunnerError.validation("artifact SHA-256 mismatch: \(artifact.path)") }
            urls.append(candidate)
        }
        return ValidatedManifest(manifest: manifest, manifestURL: url, manifestSHA256: sha256(data), kernelURL: urls[0], initramfsURL: urls[1], baseDiskURL: urls[2])
    }

    public static func sha256(_ url: URL) throws -> String {
        guard let stream = InputStream(url: url) else { throw RunnerError.validation("cannot hash: \(url.path)") }
        stream.open(); defer { stream.close() }
        var hasher = SHA256()
        var buffer = [UInt8](repeating: 0, count: 1024 * 1024)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: buffer.count)
            if count < 0 { throw RunnerError.validation("cannot hash: \(url.path)") }
            if count == 0 { break }
            hasher.update(data: Data(buffer[0..<count]))
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    public static func sha256(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

    private static func rejectUnknownFields(_ data: Data) throws {
        guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw RunnerError.validation("manifest root must be an object") }
        try exact(root, ["schema_version", "product", "version", "architecture", "artifacts", "kernel_command_line", "repository_share", "base_disk_policy", "build_input_set_sha256"], "manifest")
        guard let artifacts = root["artifacts"] as? [String: Any], let repo = root["repository_share"] as? [String: Any], let policy = root["base_disk_policy"] as? [String: Any] else { throw RunnerError.validation("manifest nested objects are missing") }
        try exact(artifacts, ["kernel", "initramfs", "base_disk"], "artifacts")
        for key in ["kernel", "initramfs", "base_disk"] {
            guard let value = artifacts[key] as? [String: Any] else { throw RunnerError.validation("artifact \(key) must be an object") }
            try exact(value, ["path", "bytes", "sha256"], "artifacts.\(key)")
        }
        try exact(repo, ["tag", "mount_path", "apt_source", "read_only"], "repository_share")
        try exact(policy, ["finalized_mode", "stateful_boot_mode"], "base_disk_policy")
    }

    private static func exact(_ object: [String: Any], _ fields: Set<String>, _ name: String) throws {
        guard Set(object.keys) == fields else { throw RunnerError.validation("\(name) fields mismatch") }
    }
}
