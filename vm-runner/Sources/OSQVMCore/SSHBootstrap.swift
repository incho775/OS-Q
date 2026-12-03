import CoreFoundation
import CryptoKit
import Darwin
import Foundation
import Security

public struct PublicKeyRecord: Equatable, Sendable {
    public static let allowedTypes: Set<String> = [
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ]

    public let type: String
    public let blob: Data
    public let fingerprint: String
    public let authorizedKeysData: Data

    public init(contentsOf url: URL) throws {
        guard url.isFileURL else { throw RunnerError.validation("SSH public key must be a regular non-symlink file") }
        let descriptor = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0 else { throw RunnerError.validation("SSH public key must be a regular non-symlink file") }
        defer { Darwin.close(descriptor) }
        var fileInfo = stat()
        guard fstat(descriptor, &fileInfo) == 0,
              (fileInfo.st_mode & S_IFMT) == S_IFREG,
              fileInfo.st_size > 0, fileInfo.st_size <= 65_536 else {
            throw RunnerError.validation("SSH public key must be a regular non-symlink file")
        }
        var bytes = [UInt8](repeating: 0, count: Int(fileInfo.st_size))
        var offset = 0
        while offset < bytes.count {
            let count = bytes.withUnsafeMutableBytes { buffer in
                Darwin.read(descriptor, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
            }
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { throw RunnerError.validation("cannot read SSH public key") }
            offset += count
        }
        var extra: UInt8 = 0
        guard Darwin.read(descriptor, &extra, 1) == 0 else { throw RunnerError.validation("SSH public key changed while being read") }
        try self.init(data: Data(bytes))
    }

    public init(data source: Data) throws {
        var bytes = [UInt8](source)
        guard !bytes.isEmpty else { throw RunnerError.validation("SSH public key record is empty") }
        if bytes.last == 0x0a { bytes.removeLast() }
        guard !bytes.isEmpty,
              !bytes.contains(0x0a),
              bytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7e }) else {
            throw RunnerError.validation("SSH public key must be exactly one printable LF-terminated record")
        }
        let record = String(decoding: bytes, as: UTF8.self)
        let fields = record.split(separator: " ", omittingEmptySubsequences: true)
        guard fields.count >= 2 else { throw RunnerError.validation("SSH public key record is incomplete") }
        let textualType = String(fields[0])
        guard Self.allowedTypes.contains(textualType) else {
            throw RunnerError.validation("SSH public key type is not allowed")
        }
        let encoded = String(fields[1])
        guard encoded.range(of: "^[A-Za-z0-9+/]+={0,2}$", options: .regularExpression) != nil,
              let decoded = Data(base64Encoded: encoded),
              decoded.base64EncodedString() == encoded else {
            throw RunnerError.validation("SSH public key base64 is invalid or non-canonical")
        }
        try Self.validateBlob(decoded, textualType: textualType)
        type = textualType
        blob = decoded
        fingerprint = "SHA256:" + Data(SHA256.hash(data: decoded)).base64EncodedString().replacingOccurrences(of: "=", with: "")
        authorizedKeysData = Data("\(textualType) \(encoded)\n".utf8)
    }

    private static func validateBlob(_ blob: Data, textualType: String) throws {
        var reader = SSHWireReader(data: blob)
        let algorithm = try reader.readString()
        guard String(data: algorithm, encoding: .utf8) == textualType else {
            throw RunnerError.validation("SSH public key text and blob types do not match")
        }
        switch textualType {
        case "ssh-ed25519":
            guard try reader.readString().count == 32 else { throw RunnerError.validation("invalid Ed25519 public key blob") }
        case "ssh-rsa":
            try validatePositiveMPInt(reader.readString())
            try validatePositiveMPInt(reader.readString())
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            let curve = String(data: try reader.readString(), encoding: .utf8)
            let expectedCurve = String(textualType.dropFirst("ecdsa-sha2-".count))
            guard curve == expectedCurve else { throw RunnerError.validation("ECDSA curve does not match key type") }
            let point = try reader.readString()
            let expectedPointSize = ["nistp256": 65, "nistp384": 97, "nistp521": 133][expectedCurve]
            guard point.first == 0x04, point.count == expectedPointSize else { throw RunnerError.validation("invalid ECDSA public point") }
        case "sk-ssh-ed25519@openssh.com":
            guard try reader.readString().count == 32, !(try reader.readString()).isEmpty else { throw RunnerError.validation("invalid security-key Ed25519 blob") }
        case "sk-ecdsa-sha2-nistp256@openssh.com":
            guard String(data: try reader.readString(), encoding: .utf8) == "nistp256" else { throw RunnerError.validation("invalid security-key ECDSA curve") }
            let point = try reader.readString()
            guard point.count == 65, point.first == 0x04, !(try reader.readString()).isEmpty else { throw RunnerError.validation("invalid security-key ECDSA blob") }
        default:
            throw RunnerError.validation("SSH public key type is not allowed")
        }
        guard reader.isAtEnd else { throw RunnerError.validation("SSH public key blob has trailing fields") }
    }

    private static func validatePositiveMPInt(_ data: Data) throws {
        guard !data.isEmpty, data.contains(where: { $0 != 0 }), data.first! & 0x80 == 0 else { throw RunnerError.validation("invalid RSA public key integer") }
        if data.count > 1, data.first == 0, data[data.index(after: data.startIndex)] & 0x80 == 0 {
            throw RunnerError.validation("non-canonical RSA public key integer")
        }
    }
}

private struct SSHWireReader {
    let data: Data
    var offset = 0
    var isAtEnd: Bool { offset == data.count }

    mutating func readString() throws -> Data {
        guard data.count - offset >= 4 else { throw RunnerError.validation("truncated SSH public key blob") }
        let length = data[offset..<(offset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        offset += 4
        guard Int(length) <= data.count - offset else {
            throw RunnerError.validation("invalid SSH public key field length")
        }
        let result = data[offset..<(offset + Int(length))]
        offset += Int(length)
        return Data(result)
    }
}

public final class InitShare: @unchecked Sendable {
    public let directoryURL: URL
    public let nonce: String
    public let fingerprint: String
    private var cleanupRequired = true

    public init(publicKey: PublicKeyRecord, parentDirectory: URL = FileManager.default.temporaryDirectory) throws {
        var random = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, random.count, &random) == errSecSuccess else {
            throw RunnerError.runtime("secure SSH nonce generation failed")
        }
        nonce = random.map { String(format: "%02x", $0) }.joined()
        fingerprint = publicKey.fingerprint

        var template = Array(parentDirectory.appendingPathComponent("osq-init.XXXXXX").path.utf8CString)
        guard let created = mkdtemp(&template) else { throw RunnerError.runtime("cannot create secure osq-init directory") }
        directoryURL = URL(fileURLWithPath: String(cString: created), isDirectory: true)
        do {
            guard chmod(directoryURL.path, S_IRWXU) == 0 else { throw RunnerError.runtime("cannot secure osq-init directory") }
            try Self.writeExclusive(publicKey.authorizedKeysData, to: directoryURL.appendingPathComponent("authorized_keys"))
            try Self.writeExclusive(Data(nonce.utf8), to: directoryURL.appendingPathComponent("nonce"))
        } catch {
            try? FileManager.default.removeItem(at: directoryURL)
            cleanupRequired = false
            throw error
        }
    }

    public func cleanup(fileManager: FileManager = .default) throws {
        guard cleanupRequired else { return }
        if fileManager.fileExists(atPath: directoryURL.path) { try fileManager.removeItem(at: directoryURL) }
        cleanupRequired = false
    }

    deinit { if cleanupRequired { try? FileManager.default.removeItem(at: directoryURL) } }

    private static func writeExclusive(_ data: Data, to url: URL) throws {
        let descriptor = Darwin.open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, S_IRUSR)
        guard descriptor >= 0 else { throw RunnerError.runtime("cannot create secure osq-init material") }
        defer { Darwin.close(descriptor) }
        guard fchmod(descriptor, S_IRUSR) == 0 else { throw RunnerError.runtime("cannot secure osq-init material") }
        try data.withUnsafeBytes { rawBuffer in
            guard let start = rawBuffer.baseAddress else { return }
            var written = 0
            while written < rawBuffer.count {
                let count = Darwin.write(descriptor, start.advanced(by: written), rawBuffer.count - written)
                guard count > 0 else { throw RunnerError.runtime("cannot write secure osq-init material") }
                written += count
            }
        }
    }
}

public final class RuntimeResourceOwner: @unchecked Sendable {
    public private(set) var initShare: InitShare?
    public private(set) var disposableDisk: DisposableDisk?
    public private(set) var stateDisk: StateDisk?
    public private(set) var cleanupCount = 0
    private var cleaned = false

    public init() {}
    public func attach(initShare: InitShare) { precondition(self.initShare == nil && cleanupCount == 0); self.initShare = initShare }
    public func attach(disposableDisk: DisposableDisk) { precondition(self.disposableDisk == nil && cleanupCount == 0); self.disposableDisk = disposableDisk }
    public func attach(stateDisk: StateDisk) { precondition(self.stateDisk == nil && cleanupCount == 0); self.stateDisk = stateDisk }

    public func cleanup() throws {
        guard !cleaned else { return }
        cleanupCount += 1
        var firstError: Error?
        do { try disposableDisk?.cleanup() } catch { firstError = error }
        do { try initShare?.cleanup() } catch { if firstError == nil { firstError = error } }
        stateDisk?.release()
        if let firstError { throw firstError }
        cleaned = true
    }

    deinit { try? cleanup() }
}

public struct SSHKeyAcknowledgement: Equatable, Sendable {
    public let nonce: String
    public let fingerprint: String
    public init(nonce: String, fingerprint: String) { self.nonce = nonce; self.fingerprint = fingerprint }
}

public struct GuestIPAddress: Equatable, Sendable {
    public let address: String
    public init(address: String) { self.address = address }
}
public struct GuestReadiness: Equatable, Sendable {
    public let network: Bool
    public let ssh: Bool
    public let bootID: UUID
    public init(network: Bool, ssh: Bool, bootID: UUID) { self.network = network; self.ssh = ssh; self.bootID = bootID }
}

public enum StructuredSerialEvent: Equatable, Sendable {
    case sshKey(SSHKeyAcknowledgement)
    case ip(GuestIPAddress)
    case ready(GuestReadiness)
}

public enum SerialParseFailure: Error, Equatable, Sendable {
    case malformedRecord(String)
    case pendingBufferOverflow
}

public enum SSHGateMode: Equatable, Sendable { case disabled, optional, required }
public enum SSHGateStatus: Equatable, Sendable { case disabled, observing, waiting, open, failed }
public enum SSHGateAction: Equatable, Sendable { case none, opened, fail(RunnerError) }

public struct SSHGateModel: Equatable, Sendable {
    public static let requiredTimeoutSeconds: Double = 30.0
    public let mode: SSHGateMode
    public let expectedNonce: String?
    public let expectedFingerprint: String?
    public private(set) var status: SSHGateStatus
    public private(set) var acknowledgementSeen = false
    public private(set) var readinessSeen = false

    public init(mode: SSHGateMode, expectedNonce: String? = nil, expectedFingerprint: String? = nil) {
        self.mode = mode
        self.expectedNonce = expectedNonce
        self.expectedFingerprint = expectedFingerprint
        switch mode {
        case .disabled: status = .disabled
        case .optional: status = .observing
        case .required: status = .waiting
        }
    }

    public mutating func handle(_ result: Result<StructuredSerialEvent, SerialParseFailure>) -> SSHGateAction {
        guard mode != .disabled, status != .failed else { return .none }
        switch result {
        case .failure(.pendingBufferOverflow):
            return fail(.sshAcknowledgementMismatch)
        case .failure(.malformedRecord(let kind)):
            return kind == "OSQ_SSH_KEY" ? fail(.sshAcknowledgementMismatch) : .none
        case .success(.sshKey(let acknowledgement)):
            guard !acknowledgementSeen else { return fail(.sshAcknowledgementMismatch) }
            acknowledgementSeen = true
            guard acknowledgement.nonce == expectedNonce, acknowledgement.fingerprint == expectedFingerprint else {
                return fail(.sshAcknowledgementMismatch)
            }
            if mode == .optional || readinessSeen { status = .open; return .opened }
        case .success(.ready):
            readinessSeen = true
            if mode == .required, acknowledgementSeen { status = .open; return .opened }
        case .success(.ip):
            break
        }
        return .none
    }

    public mutating func timedOut() -> SSHGateAction {
        guard mode == .required, status != .open, status != .failed else { return .none }
        return fail(.sshReadyTimeout)
    }

    private mutating func fail(_ error: RunnerError) -> SSHGateAction {
        status = .failed
        return .fail(error)
    }
}
