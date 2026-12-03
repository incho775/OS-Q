import CoreFoundation
import Darwin
import Foundation

public struct GuestRecord: Codable, Equatable, Sendable {
    public let kind: String; public let json: String; public let milliseconds: Int
    public init(kind: String, json: String, milliseconds: Int) { self.kind = kind; self.json = json; self.milliseconds = milliseconds }
}
public struct SerialObservation: Equatable, Sendable {
    public var loginPromptMS: Int?; public var records: [GuestRecord]
    public init(loginPromptMS: Int?, records: [GuestRecord]) { self.loginPromptMS = loginPromptMS; self.records = records }
}

public final class SerialParser: @unchecked Sendable {
    private var pending = ""
    private let started: ContinuousClock.Instant
    private let maximumPendingBytes: Int
    public private(set) var observation = SerialObservation(loginPromptMS: nil, records: [])
    public var onLoginPrompt: (() -> Void)?
    public var onStructuredEvent: ((Result<StructuredSerialEvent, SerialParseFailure>) -> Void)?
    public init(clockStart: ContinuousClock.Instant = .now, maximumPendingBytes: Int = 65_536) {
        precondition(maximumPendingBytes > 0)
        started = clockStart
        self.maximumPendingBytes = maximumPendingBytes
    }
    public func consume(_ data: Data) {
        pending += String(decoding: data, as: UTF8.self)
        detectLogin()
        while true {
            let bytes = Array(pending.utf8)
            guard let newline = bytes.firstIndex(of: 0x0a) else { break }
            var lineBytes = Array(bytes[..<newline])
            pending = String(decoding: bytes[(newline + 1)...], as: UTF8.self)
            if lineBytes.last == 0x0d { lineBytes.removeLast() }
            parseRecord(String(decoding: lineBytes, as: UTF8.self))
        }
        if pending.utf8.count > maximumPendingBytes {
            pending.removeAll(keepingCapacity: false)
            onStructuredEvent?(.failure(.pendingBufferOverflow))
        }
    }
    private func milliseconds() -> Int { Int(started.duration(to: .now).components.seconds * 1000) + Int(started.duration(to: .now).components.attoseconds / 1_000_000_000_000_000) }
    private func detectLogin() {
        guard observation.loginPromptMS == nil, pending.range(of: "(?m)(^|\\n)[^\\r\\n]* login: ?", options: .regularExpression) != nil else { return }
        observation.loginPromptMS = milliseconds(); onLoginPrompt?()
    }
    private func parseRecord(_ line: String) {
        for kind in ["OSQ_SSH_KEY", "OSQ_IP", "OSQ_READY"] {
            let prefix = kind + " "
            guard line.hasPrefix(kind) else { continue }
            guard line == kind || line.hasPrefix(prefix) else {
                onStructuredEvent?(.failure(.malformedRecord(kind)))
                return
            }
            let json = line == kind ? "" : String(line.dropFirst(prefix.count))
            guard let event = parseStructured(kind: kind, json: json) else {
                onStructuredEvent?(.failure(.malformedRecord(kind)))
                return
            }
            observation.records.append(GuestRecord(kind: kind, json: json, milliseconds: milliseconds()))
            onStructuredEvent?(.success(event))
            return
        }
    }

    private func parseStructured(kind: String, json: String) -> StructuredSerialEvent? {
        guard json.first == "{", json.last == "}",
              let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        switch kind {
        case "OSQ_SSH_KEY":
            let fields: Set<String> = ["nonce", "fingerprint"]
            guard Set(object.keys) == fields, Self.hasExactlyOneJSONKeyOccurrence(json, fields: fields),
                  let nonce = object["nonce"] as? String,
                  nonce.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
                  let fingerprint = object["fingerprint"] as? String,
                  fingerprint.range(of: "^SHA256:[A-Za-z0-9+/]{43}$", options: .regularExpression) != nil else { return nil }
            return .sshKey(SSHKeyAcknowledgement(nonce: nonce, fingerprint: fingerprint))
        case "OSQ_IP":
            let fields: Set<String> = ["address"]
            guard Set(object.keys) == fields, Self.hasExactlyOneJSONKeyOccurrence(json, fields: fields),
                  let address = object["address"] as? String, Self.isIPAddress(address) else { return nil }
            return .ip(GuestIPAddress(address: address))
        case "OSQ_READY":
            let fields: Set<String> = ["network", "ssh", "boot_id"]
            guard Set(object.keys) == fields, Self.hasExactlyOneJSONKeyOccurrence(json, fields: fields),
                  Self.isTrueBoolean(object["network"]), Self.isTrueBoolean(object["ssh"]),
                  let bootIDText = object["boot_id"] as? String, !bootIDText.isEmpty,
                  let bootID = UUID(uuidString: bootIDText) else { return nil }
            return .ready(GuestReadiness(network: true, ssh: true, bootID: bootID))
        default:
            return nil
        }
    }

    private static func isTrueBoolean(_ value: Any?) -> Bool {
        guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return false }
        return number.boolValue
    }

    private static func hasExactlyOneJSONKeyOccurrence(_ json: String, fields: Set<String>) -> Bool {
        let range = NSRange(json.startIndex..<json.endIndex, in: json)
        let keyPattern = #"\"(?:[^\"\\]|\\.)*\"\s*:"#
        guard let allKeys = try? NSRegularExpression(pattern: keyPattern), allKeys.numberOfMatches(in: json, range: range) == fields.count else { return false }
        return fields.allSatisfy { field in
            let escaped = NSRegularExpression.escapedPattern(for: field)
            guard let expression = try? NSRegularExpression(pattern: "\\\"\(escaped)\\\"\\s*:") else { return false }
            return expression.numberOfMatches(in: json, range: range) == 1
        }
    }

    private static func isIPAddress(_ value: String) -> Bool {
        var ipv4 = in_addr()
        if value.withCString({ inet_pton(AF_INET, $0, &ipv4) }) == 1 { return true }
        var ipv6 = in6_addr()
        return value.withCString { inet_pton(AF_INET6, $0, &ipv6) } == 1
    }
}

public struct MetricsDocument: Codable, Equatable, Sendable {
    public let schemaVersion: Int; public let documentKind: String; public let artifactManifestSHA256: String; public let runnerBuildID: String; public let runs: [MetricsRun]
    enum CodingKeys: String, CodingKey { case schemaVersion = "schema_version", documentKind = "document_kind", artifactManifestSHA256 = "artifact_manifest_sha256", runnerBuildID = "runner_build_id", runs }
}
public struct MetricsRun: Codable, Equatable, Sendable {
    public let runID: String; public let loginPromptMS: Int; public let osqReadyMS: Int; public let assignedMemoryMiB: Int; public let balloonDeviceCount: Int
    enum CodingKeys: String, CodingKey { case runID = "run_id", loginPromptMS = "login_prompt_ms", osqReadyMS = "osq_ready_ms", assignedMemoryMiB = "assigned_memory_mib", balloonDeviceCount = "balloon_device_count" }
}
public enum MetricsBuilder {
    public static let runnerBuildID = "osq-vm-swift-2"

    public static func build(manifestSHA256: String, buildID: String, runID: String, memoryMiB: Int, observation: SerialObservation) -> MetricsDocument? {
        guard let login = observation.loginPromptMS, let ready = observation.records.first(where: { $0.kind == "OSQ_READY" }) else { return nil }
        return MetricsDocument(schemaVersion: 1, documentKind: "runner", artifactManifestSHA256: manifestSHA256, runnerBuildID: buildID, runs: [MetricsRun(runID: runID, loginPromptMS: login, osqReadyMS: ready.milliseconds, assignedMemoryMiB: memoryMiB, balloonDeviceCount: 1)])
    }
}

public enum MetricsWriter {
    public static func writeRequired(
        path: String,
        manifestSHA256: String,
        buildID: String,
        runID: String,
        memoryMiB: Int,
        observation: SerialObservation
    ) throws {
        guard let metrics = MetricsBuilder.build(
            manifestSHA256: manifestSHA256,
            buildID: buildID,
            runID: runID,
            memoryMiB: memoryMiB,
            observation: observation
        ) else {
            throw RunnerError.runtime("requested metrics are incomplete: login prompt and OSQ_READY are required")
        }
        do {
            let data = try JSONEncoder.pretty.encode(metrics)
            try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        } catch {
            throw RunnerError.runtime("cannot write requested metrics: \(path)")
        }
    }
}

public struct RunObservationReport: Codable, Equatable, Sendable {
    public let schemaVersion: Int
    public let runID: String
    public let loginPromptMS: Int?
    public let guestRecords: [GuestRecord]
    public let shutdownTrigger: ShutdownTrigger?
    public let requestStopIssued: Bool
    public let forcedStopIssued: Bool
    public let terminalStopReason: TerminalStopReason?
    public let shutdownDurationMS: Int?
    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version", runID = "run_id", loginPromptMS = "login_prompt_ms", guestRecords = "guest_records"
        case shutdownTrigger = "shutdown_trigger", requestStopIssued = "request_stop_issued", forcedStopIssued = "forced_stop_issued"
        case terminalStopReason = "terminal_stop_reason", shutdownDurationMS = "shutdown_duration_ms"
    }
    public init(runID: String, observation: SerialObservation, shutdown: ShutdownEvidence) {
        schemaVersion = 2
        self.runID = runID
        loginPromptMS = observation.loginPromptMS
        guestRecords = observation.records
        shutdownTrigger = shutdown.trigger
        requestStopIssued = shutdown.requestStopIssued
        forcedStopIssued = shutdown.forcedStopIssued
        terminalStopReason = shutdown.terminalStopReason
        shutdownDurationMS = shutdown.shutdownDurationMS
    }
}
