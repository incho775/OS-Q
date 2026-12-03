import Foundation
import OSQVMCore

do {
    let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true).standardizedFileURL
    let options = try RunnerOptions.parse(Array(CommandLine.arguments.dropFirst()))
    let manifestURL = URL(fileURLWithPath: options.manifestPath, relativeTo: root).standardizedFileURL
    let validated = try ManifestLoader.load(url: manifestURL, repositoryRoot: root)
    if options.preflightOnly { exit(0) }
    let runner = VirtualMachineRunner(options: options, validated: validated, repositoryRoot: root)
    exit(try runner.run())
} catch let error as RunnerError {
    FileHandle.standardError.write(Data((error.description + "\n").utf8)); exit(error.exitCode)
} catch {
    FileHandle.standardError.write(Data(("OSQ_E_INTERNAL: \(error.localizedDescription)\n").utf8)); exit(70)
}
