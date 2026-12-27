//
//  RecommendedAppsConfig.swift
//  SodaClean
//
//  Created by zt on 2026/12/26.
//

import Foundation

struct RecommendedApp: Codable, Equatable, Identifiable {
    let id: String
    let name: String
    let description: String
    let iconURL: URL?
    let storeURL: URL
}

struct RecommendedAppsConfig: Codable {
    struct AppEntry: Codable {
        let id: String
        let name: String
        let description: String?
        let iconUrl: String?
        let storeUrl: String

        enum CodingKeys: String, CodingKey {
            case id
            case name
            case description
            case iconUrl = "icon_url"
            case storeUrl = "store_url"
        }
    }

    let schemaVersion: Int
    let updatedAt: String
    let source: String?
    let apps: [AppEntry]
}

enum RecommendedAppsConfigValidation {
    static let maxBytes = 1_048_576
    static let maxEntries = 200
    static let maxNameLength = 120
    static let maxDescriptionLength = 500
    static let maxIDLength = 255
    static let maxURLLength = 2048

    static func decode(_ data: Data) -> (apps: [RecommendedApp]?, error: String?) {
        guard data.count <= maxBytes else { return (nil, "config-too-large") }
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return (nil, "invalid-json")
        }
        let allowedTopLevel: Set<String> = ["schemaVersion", "updatedAt", "source", "apps"]
        guard Set(object.keys).isSubset(of: allowedTopLevel) else {
            return (nil, "unknown-field")
        }
        guard let rawApps = object["apps"] as? [[String: Any]] else {
            return (nil, "invalid-json")
        }
        let allowedAppFields: Set<String> = ["id", "name", "description", "icon_url", "store_url"]
        guard rawApps.allSatisfy({ Set($0.keys).isSubset(of: allowedAppFields) }) else {
            return (nil, "unknown-field")
        }
        guard let config = try? JSONDecoder().decode(RecommendedAppsConfig.self, from: data) else {
            return (nil, "invalid-json")
        }
        guard config.schemaVersion == 1 else { return (nil, "unsupported-schema-version") }
        guard config.updatedAt.range(of: "^\\d{4}-\\d{2}-\\d{2}$", options: .regularExpression) != nil,
              SafetyRuleDate.date(config.updatedAt) != nil else {
            return (nil, "invalid-updated-at")
        }
        guard (config.source?.count ?? 0) <= 1000 else {
            return (nil, "invalid-source-length")
        }
        guard config.apps.count <= maxEntries else { return (nil, "too-many-apps") }

        var apps: [RecommendedApp] = []
        var seen = Set<String>()
        for entry in config.apps {
            guard let id = normalizedID(entry.id) else { return (nil, "invalid-id") }
            guard let name = normalizedText(entry.name, maxLength: maxNameLength) else {
                return (nil, "invalid-name")
            }
            let description = (entry.description ?? "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            guard description.count <= maxDescriptionLength,
                  description.rangeOfCharacter(from: .newlines) == nil,
                  description.rangeOfCharacter(from: .controlCharacters) == nil else {
                return (nil, "invalid-description")
            }
            guard let storeURL = httpURL(entry.storeUrl) else {
                return (nil, "invalid-store-url")
            }
            var iconURL: URL?
            if let rawIcon = entry.iconUrl?.trimmingCharacters(in: .whitespacesAndNewlines),
               !rawIcon.isEmpty {
                guard let url = httpURL(rawIcon) else { return (nil, "invalid-icon-url") }
                iconURL = url
            }
            guard seen.insert(id).inserted else { return (nil, "duplicate-id") }
            apps.append(RecommendedApp(id: id,
                                       name: name,
                                       description: description,
                                       iconURL: iconURL,
                                       storeURL: storeURL))
        }
        return (apps, nil)
    }

    private static func normalizedID(_ raw: String) -> String? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty,
              value.count <= maxIDLength,
              value.rangeOfCharacter(from: .whitespacesAndNewlines) == nil,
              value.rangeOfCharacter(from: .controlCharacters) == nil else {
            return nil
        }
        return value
    }

    private static func normalizedText(_ raw: String, maxLength: Int) -> String? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty,
              value.count <= maxLength,
              value.rangeOfCharacter(from: .newlines) == nil,
              value.rangeOfCharacter(from: .controlCharacters) == nil else {
            return nil
        }
        return value
    }

    private static func httpURL(_ raw: String) -> URL? {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty, value.count <= maxURLLength,
              let url = URL(string: value),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host, !host.isEmpty else {
            return nil
        }
        return url
    }
}
