// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohamed-DN and NeroFS contributors
// Additional permission under AGPL-3.0 section 7: NeroFS Plugin Exception 1.0 (LICENSE-EXCEPTION.md)

import FileProvider
import Foundation
import UniformTypeIdentifiers

// The toy server's view of one item (server.py).
struct Remote: Codable {
    let id: String
    let parent: String
    let name: String
    let dir: Bool
    let size: Int
    let version: Int
}

struct Changes: Codable {
    let anchor: Int
    let updated: [Remote]
    let deleted: [String]
}

struct Failure: Error { let status: Int }

final class Item: NSObject, NSFileProviderItem {
    let r: Remote
    init(_ r: Remote) { self.r = r }

    static func id(_ s: String) -> NSFileProviderItemIdentifier { s == "root" ? .rootContainer : .init(s) }
    static func raw(_ i: NSFileProviderItemIdentifier) -> String { i == .rootContainer ? "root" : i.rawValue }

    var itemIdentifier: NSFileProviderItemIdentifier { Item.id(r.id) }
    var parentItemIdentifier: NSFileProviderItemIdentifier { Item.id(r.parent) }
    var filename: String { r.name }
    var contentType: UTType { r.dir ? .folder : (UTType(filenameExtension: (r.name as NSString).pathExtension) ?? .data) }
    var documentSize: NSNumber? { r.dir ? nil : NSNumber(value: r.size) }
    var capabilities: NSFileProviderItemCapabilities {
        [.allowsReading, .allowsWriting, .allowsRenaming, .allowsReparenting, .allowsDeleting, .allowsAddingSubItems, .allowsContentEnumerating]
    }
    var itemVersion: NSFileProviderItemVersion {
        let v = Data(String(r.version).utf8)
        return NSFileProviderItemVersion(contentVersion: v, metadataVersion: v)
    }
}

enum Server {
    static let base = URL(string: "http://127.0.0.1:8099/")!

    static func call(_ method: String, _ path: String, _ query: [String: String] = [:], body: Data? = nil) async throws -> Data {
        var parts = URLComponents(url: base.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        parts.queryItems = query.map { URLQueryItem(name: $0.key, value: $0.value) }
        var request = URLRequest(url: parts.url!)
        request.httpMethod = method
        request.httpBody = body
        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as! HTTPURLResponse).statusCode
        guard status == 200 else { throw Failure(status: status) }
        return data
    }

    static func item(_ method: String, _ path: String, _ query: [String: String], body: Data? = nil) async throws -> Item {
        Item(try JSONDecoder().decode(Remote.self, from: try await call(method, path, query, body: body)))
    }
}

func mapped(_ error: Error) -> Error {
    if let f = error as? Failure { return f.status == 404 ? NSFileProviderError(.noSuchItem) : NSFileProviderError(.cannotSynchronize) }
    return NSFileProviderError(.serverUnreachable)
}

final class Enumerator: NSObject, NSFileProviderEnumerator {
    let container: NSFileProviderItemIdentifier
    init(_ c: NSFileProviderItemIdentifier) { container = c }
    func invalidate() {}

    func enumerateItems(for observer: NSFileProviderEnumerationObserver, startingAt page: NSFileProviderPage) {
        Task {
            do {
                let q = container == .workingSet ? ["all": "1"] : ["parent": Item.raw(container)]
                let list = try JSONDecoder().decode([Remote].self, from: try await Server.call("GET", "list", q))
                observer.didEnumerate(list.map(Item.init))
                observer.finishEnumerating(upTo: nil)
            } catch { observer.finishEnumeratingWithError(mapped(error)) }
        }
    }

    func enumerateChanges(for observer: NSFileProviderChangeObserver, from anchor: NSFileProviderSyncAnchor) {
        Task {
            do {
                let since = String(decoding: anchor.rawValue, as: UTF8.self)
                let c = try JSONDecoder().decode(Changes.self, from: try await Server.call("GET", "changes", ["since": since]))
                observer.didUpdate(c.updated.map(Item.init))
                observer.didDeleteItems(withIdentifiers: c.deleted.map(Item.id))
                observer.finishEnumeratingChanges(upTo: NSFileProviderSyncAnchor(Data(String(c.anchor).utf8)), moreComing: false)
            } catch { observer.finishEnumeratingWithError(mapped(error)) }
        }
    }

    func currentSyncAnchor(completionHandler: @escaping (NSFileProviderSyncAnchor?) -> Void) {
        Task {
            let data = try? await Server.call("GET", "anchor")
            completionHandler(data.map { NSFileProviderSyncAnchor($0) })
        }
    }
}

@objc(Extension)
final class Extension: NSObject, NSFileProviderReplicatedExtension {
    let domain: NSFileProviderDomain
    required init(domain: NSFileProviderDomain) { self.domain = domain }
    func invalidate() {}

    func item(for identifier: NSFileProviderItemIdentifier, request: NSFileProviderRequest,
              completionHandler: @escaping (NSFileProviderItem?, Error?) -> Void) -> Progress {
        Task {
            do { completionHandler(try await Server.item("GET", "item", ["id": Item.raw(identifier)]), nil) }
            catch { completionHandler(nil, mapped(error)) }
        }
        return Progress()
    }

    func fetchContents(for id: NSFileProviderItemIdentifier, version: NSFileProviderItemVersion?, request: NSFileProviderRequest,
                       completionHandler: @escaping (URL?, NSFileProviderItem?, Error?) -> Void) -> Progress {
        Task {
            do {
                let item = try await Server.item("GET", "item", ["id": id.rawValue])
                let data = try await Server.call("GET", "content", ["id": id.rawValue])
                let directory = try NSFileProviderManager(for: domain)!.temporaryDirectoryURL()
                let url = directory.appendingPathComponent(UUID().uuidString)
                try data.write(to: url)
                completionHandler(url, item, nil)
            } catch { completionHandler(nil, nil, mapped(error)) }
        }
        return Progress()
    }

    func createItem(basedOn t: NSFileProviderItem, fields: NSFileProviderItemFields, contents url: URL?,
                    options: NSFileProviderCreateItemOptions = [], request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Progress {
        Task {
            do {
                let dir = t.contentType == .folder
                let body = try url.map { try Data(contentsOf: $0) }
                let item = try await Server.item("POST", "create", [
                    "parent": Item.raw(t.parentItemIdentifier), "name": t.filename, "dir": dir ? "1" : "0"], body: body)
                completionHandler(item, [], false, nil)
            } catch { completionHandler(nil, [], false, mapped(error)) }
        }
        return Progress()
    }

    func modifyItem(_ item: NSFileProviderItem, baseVersion: NSFileProviderItemVersion, changedFields: NSFileProviderItemFields,
                    contents: URL?, options: NSFileProviderModifyItemOptions = [], request: NSFileProviderRequest,
                    completionHandler: @escaping (NSFileProviderItem?, NSFileProviderItemFields, Bool, Error?) -> Void) -> Progress {
        Task {
            do {
                var q = ["id": item.itemIdentifier.rawValue, "base": String(decoding: baseVersion.contentVersion, as: UTF8.self)]
                if changedFields.contains(.filename) { q["name"] = item.filename }
                if changedFields.contains(.parentItemIdentifier) { q["parent"] = Item.raw(item.parentItemIdentifier) }
                let body = changedFields.contains(.contents) ? try contents.map { try Data(contentsOf: $0) } : nil
                if body != nil { q["contents"] = "1" }
                completionHandler(try await Server.item("POST", "modify", q, body: body), [], false, nil)
            } catch { completionHandler(nil, [], false, mapped(error)) }
        }
        return Progress()
    }

    func deleteItem(identifier: NSFileProviderItemIdentifier, baseVersion: NSFileProviderItemVersion,
                    options: NSFileProviderDeleteItemOptions = [], request: NSFileProviderRequest,
                    completionHandler: @escaping (Error?) -> Void) -> Progress {
        Task {
            do { _ = try await Server.call("POST", "delete", ["id": identifier.rawValue]); completionHandler(nil) }
            catch { completionHandler(mapped(error)) }
        }
        return Progress()
    }

    func enumerator(for id: NSFileProviderItemIdentifier, request: NSFileProviderRequest) throws -> NSFileProviderEnumerator {
        if id == .trashContainer { throw NSFileProviderError(.noSuchItem) }
        return Enumerator(id)
    }
}
