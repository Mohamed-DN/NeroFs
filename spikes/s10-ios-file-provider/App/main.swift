// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

// Adds the provider, then uses its files through the system like any other app would, and prints one
// line per check. The host reads the lines (run.sh).
import FileProvider
import UIKit

func say(_ s: String) { print("SPIKE " + s); fflush(stdout) }

struct Wrong: Error, CustomStringConvertible { let description: String }

// The system chooses the moment of each upload; on a busy test machine that took longer than 40 seconds.
func until(_ what: String, seconds: Double = 150, _ ok: () async throws -> Bool) async throws {
    let end = Date().addingTimeInterval(seconds)
    var last: Error?
    while Date() < end {
        do { if try await ok() { return } } catch { last = error }
        try await Task.sleep(nanoseconds: 500_000_000)
    }
    throw Wrong(description: "timeout: \(what) \(last.map { String(describing: $0) } ?? "")")
}

func server(_ path: String, body: String? = nil) async throws -> String {
    var r = URLRequest(url: URL(string: "http://127.0.0.1:8099/" + path)!)
    if let body { r.httpMethod = "POST"; r.httpBody = Data(body.utf8) }
    return String(decoding: try await URLSession.shared.data(for: r).0, as: UTF8.self)
}

func coordinatedRead(_ url: URL) throws -> String {
    var failure: NSError?
    var result: Result<String, Error> = .failure(Wrong(description: "not called"))
    NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &failure) { u in
        result = Result { String(decoding: try Data(contentsOf: u), as: UTF8.self) }
    }
    if let failure { throw failure }
    return try result.get()
}

func coordinatedWrite(_ url: URL, _ options: NSFileCoordinator.WritingOptions, _ work: (URL) throws -> Void) throws {
    var failure: NSError?
    var result: Result<Void, Error> = .failure(Wrong(description: "not called"))
    NSFileCoordinator().coordinate(writingItemAt: url, options: options, error: &failure) { u in
        result = Result { try work(u) }
    }
    if let failure { throw failure }
    try result.get()
}

func checks() async {
    var failed = 0
    func check(_ name: String, _ work: () async throws -> Void) async {
        let start = Date()
        do { try await work(); say("ok   \(name) (\(Int(Date().timeIntervalSince(start))) s)") } catch { failed += 1; say("FAIL \(name): \(error)") }
    }
    let domain = NSFileProviderDomain(identifier: .init("spike"), displayName: "Spike")
    // A new provider is off until the person switches it on in the Files app. This test permission does it.
    domain.testingModes = [.alwaysEnabled]
    var root = URL(fileURLWithPath: "/nonexistent")
    let manager = NSFileProviderManager(for: domain)

    await check("add the provider") {
        try? await NSFileProviderManager.remove(domain)
        // The system finds the extension some time after the installation.
        try await until("extension", seconds: 90) { try await NSFileProviderManager.add(domain); return true }
    }
    await check("find its folder") {
        guard let manager = NSFileProviderManager(for: domain) else { throw Wrong(description: "no manager") }
        try await until("root url") { root = try await manager.getUserVisibleURL(for: .rootContainer); return true }
        _ = root.startAccessingSecurityScopedResource()
    }
    await check("list") {
        try await until("hello.txt") { try FileManager.default.contentsOfDirectory(atPath: root.path).contains("hello.txt") }
    }
    await check("open a file, downloaded on demand") {
        let text = try coordinatedRead(root.appendingPathComponent("hello.txt"))
        guard text == "from the server" else { throw Wrong(description: text) }
    }
    await check("save a new file, uploaded by the system") {
        try coordinatedWrite(root.appendingPathComponent("è nuovo 👍.txt"), .forReplacing) { try Data("from the phone".utf8).write(to: $0) }
        try await until("upload") { try await server("tree").contains("è nuovo 👍.txt=from the phone") }
    }
    await check("change a file") {
        try coordinatedWrite(root.appendingPathComponent("hello.txt"), .forReplacing) { try Data("changed on the phone".utf8).write(to: $0) }
        try await until("upload") { try await server("tree").contains("hello.txt=changed on the phone") }
    }
    await check("a change on the server arrives after a signal") {
        _ = try await server("put?name=hello.txt", body: "changed on the server")
        _ = try await server("put?name=second.txt", body: "second")
        try await (manager ?? NSFileProviderManager(for: domain)!).signalEnumerator(for: .workingSet)
        try await until("second.txt") { try FileManager.default.contentsOfDirectory(atPath: root.path).contains("second.txt") }
        try await until("new content") { try coordinatedRead(root.appendingPathComponent("hello.txt")) == "changed on the server" }
    }
    await check("rename and delete") {
        let from = root.appendingPathComponent("second.txt")
        try coordinatedWrite(from, .forMoving) { try FileManager.default.moveItem(at: $0, to: root.appendingPathComponent("third.txt")) }
        try await until("rename") { try await server("tree").contains("third.txt=second") }
        try coordinatedWrite(root.appendingPathComponent("third.txt"), .forDeleting) { try FileManager.default.removeItem(at: $0) }
        try await until("delete") { try await !server("tree").contains("third.txt") }
    }
    say("done, \(failed) failed")
}

final class Delegate: UIResponder, UIApplicationDelegate {
    func application(_ a: UIApplication, didFinishLaunchingWithOptions o: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        Task { await checks() }
        return true
    }
}

UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, NSStringFromClass(Delegate.self))
