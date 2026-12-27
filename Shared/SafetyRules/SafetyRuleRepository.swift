//
//  SafetyRuleRepository.swift
//  SodaClean
//
//  Created by zt on 2026/12/21.
//

import Foundation

final class SafetyRuleRedirectGuard: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession,
                    task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        guard let originalHost = task.originalRequest?.url?.host?.lowercased(),
              let newURL = request.url,
              newURL.scheme?.lowercased() == "https",
              newURL.host?.lowercased() == originalHost else {
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }
}

struct SafetyRuleSourceValidation {
    let ruleCount: Int
    let bundleId: String
    let updatedAt: String?
    let error: String?

    var isValid: Bool { error == nil }
}

/// Loads per-bundle safety rules from the built-in repository and any
/// user-added sources, caches each source independently and falls back to the
/// built-in generic rules when no remote rules are available.
actor SafetyRuleRepository {
    static let shared = SafetyRuleRepository()

    private struct CacheMeta: Codable {
        var url: String
        var etag: String?
        var fetchedAt: Date
        var notFound: Bool
    }

    private enum FetchResult {
        case notModified(etag: String?)
        case notFound
        case data(Data, etag: String?, url: String)
        case failure(String)
    }

    private enum AppNameFetchOutcome {
        case names(data: Data, names: [String: String], url: String, etag: String?)
        case notModified
    }

    private enum RecommendedAppsFetchOutcome {
        case apps(data: Data, apps: [RecommendedApp], url: String, etag: String?)
        case notModified
    }

    private let session: URLSession
    private let cacheDirectory: URL
    private var memoryCache: [String: (rules: LoadedSafetyRules, storedAt: Date)] = [:]
    private var appNameCache: (names: [String: String], storedAt: Date)?
    private var appNameFailureAt: Date?
    private var recommendedAppsCache: (apps: [RecommendedApp], storedAt: Date)?
    private var recommendedAppsFailureAt: Date?

    private static let mirrorBaseURL = "https://cdn.jsdelivr.net/gh/willonboy/SodaClean@master/rules"
    private static let appNameURLs: [URL] = [
        URL(string: "https://raw.githubusercontent.com/willonboy/SodaClean/master/config/app-names.json")!,
        URL(string: "https://gcore.jsdelivr.net/gh/willonboy/SodaClean@master/config/app-names.json")!,
        URL(string: "https://jsdelivr.b-cdn.net/gh/willonboy/SodaClean@master/config/app-names.json")!,
        URL(string: "https://cdn.jsdelivr.net/gh/willonboy/SodaClean@master/config/app-names.json")!,
    ]
    private static let recommendedAppsURLs: [URL] = [
        URL(string: "https://raw.githubusercontent.com/willonboy/SodaClean/master/config/recommended-apps.json")!,
        URL(string: "https://gcore.jsdelivr.net/gh/willonboy/SodaClean@master/config/recommended-apps.json")!,
        URL(string: "https://jsdelivr.b-cdn.net/gh/willonboy/SodaClean@master/config/recommended-apps.json")!,
        URL(string: "https://cdn.jsdelivr.net/gh/willonboy/SodaClean@master/config/recommended-apps.json")!,
    ]
    private static let successTTL: TimeInterval = 24 * 60 * 60
    private static let failureTTL: TimeInterval = 60 * 60
    private static let memoryTTL: TimeInterval = 10 * 60
    private static let maxFileBytes = 1_048_576
    private static let maxMergedRules = 2048

    private static let guardedSession: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 5
        configuration.timeoutIntervalForResource = 10
        return URLSession(configuration: configuration,
                          delegate: SafetyRuleRedirectGuard(),
                          delegateQueue: nil)
    }()

    init(session: URLSession = SafetyRuleRepository.guardedSession, cacheDirectory: URL? = nil) {
        self.session = session
        if let cacheDirectory {
            self.cacheDirectory = cacheDirectory
        } else {
            let base = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            self.cacheDirectory = base
                .appendingPathComponent("SodaClean", isDirectory: true)
                .appendingPathComponent("SafetyRules", isDirectory: true)
        }
    }

    func load(bundleId: String,
              sources: [RuleSource] = [],
              forceRefresh: Bool = false) async -> LoadedSafetyRules {
        let normalized = bundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard SafetyRuleValidation.isBundleIdentifier(normalized) else {
            return generic(bundleId: normalized, sourceName: L10n.text("通用规则"), error: "invalid-bundle-id")
        }

        var allRules: [SafetyRule] = []
        var sourceNames: [String] = []
        var errors: [String] = []
        var updatedAt: String?
        var firstURL: String?
        var statuses: [String: String] = [:]
        var fetchedAt: [String: Date] = [:]

        let lookupKeys = SafetyRuleValidation.lookupKeys(for: normalized)
        let builtIn = RuleSourceDefaults.builtIn
        let enabledSources = [builtIn] + sources.filter { $0.enabled && $0.id != builtIn.id }
        for source in enabledSources {
            var sourceResult: LoadedSafetyRules?
            var lastError = "no-rule"
            for key in lookupKeys {
                let candidate = await loadSource(source, bundleId: key, forceRefresh: forceRefresh)
                if !candidate.rules.isEmpty {
                    sourceResult = candidate
                    break
                }
                lastError = candidate.error ?? lastError
            }
            let result = sourceResult ?? generic(bundleId: normalized,
                                                 sourceName: source.name,
                                                 error: lastError)
            statuses[source.id.uuidString] = result.error ?? ""
            fetchedAt[source.id.uuidString] = Date()
            if !result.rules.isEmpty {
                allRules.append(contentsOf: result.rules)
                sourceNames.append(source.name)
                if updatedAt == nil { updatedAt = result.updatedAt }
                if firstURL == nil { firstURL = result.url }
            }
            if let error = result.error, !error.isEmpty {
                errors.append("\(source.name): \(error)")
            }
        }

        if allRules.count > Self.maxMergedRules {
            allRules = Array(allRules.prefix(Self.maxMergedRules))
            errors.append("too-many-rules")
        }

        guard !allRules.isEmpty else {
            return LoadedSafetyRules(bundleId: normalized,
                                     source: .generic,
                                     rules: [],
                                     updatedAt: nil,
                                     url: nil,
                                     error: errors.first ?? "no-rule",
                                     sourceNames: [L10n.text("通用规则")],
                                     errors: errors,
                                     statuses: statuses,
                                     fetchedAt: fetchedAt)
        }

        return LoadedSafetyRules(bundleId: normalized,
                                 source: .remote,
                                 rules: allRules,
                                 updatedAt: updatedAt,
                                 url: firstURL,
                                 error: nil,
                                 sourceNames: sourceNames,
                                 errors: errors,
                                 statuses: statuses,
                                 fetchedAt: fetchedAt)
    }

    func validateSource(urlTemplate: String, bundleId: String) async -> SafetyRuleSourceValidation {
        let key = bundleId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard SafetyRuleValidation.isBundleIdentifier(key) else {
            return SafetyRuleSourceValidation(ruleCount: 0,
                                              bundleId: key,
                                              updatedAt: nil,
                                              error: "invalid-bundle-id")
        }
        guard RuleSourceValidation.isValidURL(urlTemplate) else {
            return SafetyRuleSourceValidation(ruleCount: 0,
                                              bundleId: key,
                                              updatedAt: nil,
                                              error: "invalid-url")
        }
        let source = RuleSource(id: UUID(),
                                name: "validation",
                                urlTemplate: urlTemplate,
                                enabled: true,
                                addedAt: Date(),
                                lastFetchedAt: nil,
                                lastError: nil)
        var lastError = "invalid-url"
        for lookupKey in SafetyRuleValidation.lookupKeys(for: key) {
            guard let url = source.resolvedURL(for: lookupKey) else { continue }
            switch await fetch(url: url, etag: nil) {
            case .data(let data, _, _):
                let decoded = decodeRuleFile(data: data, bundleId: lookupKey)
                if let file = decoded.file {
                    return SafetyRuleSourceValidation(ruleCount: file.rules.count,
                                                      bundleId: file.bundleId,
                                                      updatedAt: file.updatedAt,
                                                      error: nil)
                }
                lastError = decoded.error ?? "invalid-rule"
            case .notFound:
                lastError = "not-found"
            case .failure(let message):
                lastError = message
            case .notModified:
                lastError = "not-modified"
            }
        }
        return SafetyRuleSourceValidation(ruleCount: 0,
                                          bundleId: key,
                                          updatedAt: nil,
                                          error: lastError)
    }

    func loadAppNames(forceRefresh: Bool = false) async -> [String: String] {
        let now = Date()
        if !forceRefresh,
           let cached = appNameCache,
           now.timeIntervalSince(cached.storedAt) < Self.memoryTTL {
            return cached.names
        }

        let paths = appNameCachePaths()
        let meta = readMeta(paths.meta)
        let cached = readCachedAppNames(paths: paths)

        if !forceRefresh, let meta, let cached,
           now.timeIntervalSince(meta.fetchedAt) < Self.successTTL {
            rememberAppNames(cached, at: now)
            return cached
        }
        if !forceRefresh, let failureAt = appNameFailureAt,
           now.timeIntervalSince(failureAt) < Self.failureTTL {
            if let cached {
                rememberFailedAppNames(cached, at: now)
                return cached
            }
            return [:]
        }

        if let outcome = await fetchAppNames(cachedETag: meta?.etag, cachedURL: meta?.url) {
            switch outcome {
            case .names(let data, let names, let url, let etag):
                storeAppNames(data: data,
                              names: names,
                              url: url,
                              etag: etag,
                              paths: paths,
                              now: now)
                return names
            case .notModified:
                if let cached {
                    var nextMeta = meta ?? CacheMeta(url: Self.appNameURLs[0].absoluteString,
                                                     etag: nil,
                                                     fetchedAt: now,
                                                     notFound: false)
                    nextMeta.fetchedAt = now
                    writeMeta(paths.meta, meta: nextMeta)
                    rememberAppNames(cached, at: now)
                    return cached
                }
            }
        }

        appNameFailureAt = now
        if let cached {
            rememberFailedAppNames(cached, at: now)
            return cached
        }
        return [:]
    }

    /// Loads the remote app-name config from the first reachable source.
    /// GitHub raw and the jsDelivr CDN endpoints are queried in parallel so a
    /// blocked or reset connection does not delay the remaining mirrors.
    private func fetchAppNames(cachedETag: String?,
                               cachedURL: String?) async -> AppNameFetchOutcome? {
        let cachedPrimary = cachedURL != nil && cachedURL == Self.appNameURLs.first?.absoluteString
        return await withTaskGroup(of: (index: Int, outcome: AppNameFetchOutcome?).self) { group -> AppNameFetchOutcome? in
            var receivedNotModified = false
            var primaryDone = false
            var deferredData: AppNameFetchOutcome?
            for (index, url) in Self.appNameURLs.enumerated() {
                let etag = url.absoluteString == cachedURL ? cachedETag : nil
                group.addTask {
                    let outcome: AppNameFetchOutcome?
                    switch await self.fetch(url: url, etag: etag) {
                    case .data(let data, let etag, let responseURL):
                        if let names = AppNameConfigValidation.decode(data).names {
                            outcome = .names(data: data,
                                             names: names,
                                             url: responseURL,
                                             etag: etag)
                        } else {
                            outcome = nil
                        }
                    case .notModified:
                        outcome = .notModified
                    case .notFound, .failure:
                        outcome = nil
                    }
                    return (index, outcome)
                }
            }
            for await (index, outcome) in group {
                if index == 0 {
                    primaryDone = true
                    if cachedPrimary {
                        if let outcome {
                            if case .notModified = outcome {
                                group.cancelAll()
                                return .notModified
                            }
                            group.cancelAll()
                            return outcome
                        }
                        if let deferredData {
                            group.cancelAll()
                            return deferredData
                        }
                        continue
                    }
                }
                guard let outcome else { continue }
                if case .notModified = outcome {
                    receivedNotModified = true
                    continue
                }
                if cachedPrimary && index != 0 {
                    if deferredData == nil { deferredData = outcome }
                    if primaryDone {
                        group.cancelAll()
                        return deferredData
                    }
                    continue
                }
                group.cancelAll()
                return outcome
            }
            if let deferredData { return deferredData }
            return receivedNotModified ? .notModified : nil
        }
    }

    func loadRecommendedApps(forceRefresh: Bool = false) async -> [RecommendedApp] {
        let now = Date()
        if !forceRefresh,
           let cached = recommendedAppsCache,
           now.timeIntervalSince(cached.storedAt) < Self.memoryTTL {
            return cached.apps
        }

        let paths = recommendedAppsCachePaths()
        let meta = readMeta(paths.meta)
        let cached = readCachedRecommendedApps(paths: paths)

        if !forceRefresh, let meta, let cached,
           now.timeIntervalSince(meta.fetchedAt) < Self.successTTL {
            rememberRecommendedApps(cached, at: now)
            return cached
        }
        if !forceRefresh, let failureAt = recommendedAppsFailureAt,
           now.timeIntervalSince(failureAt) < Self.failureTTL {
            if let cached {
                rememberFailedRecommendedApps(cached, at: now)
                return cached
            }
            return []
        }

        if let outcome = await fetchRecommendedApps(cachedETag: meta?.etag, cachedURL: meta?.url) {
            switch outcome {
            case .apps(let data, let apps, let url, let etag):
                storeRecommendedApps(data: data,
                                     apps: apps,
                                     url: url,
                                     etag: etag,
                                     paths: paths,
                                     now: now)
                return apps
            case .notModified:
                if let cached {
                    var nextMeta = meta ?? CacheMeta(url: Self.recommendedAppsURLs[0].absoluteString,
                                                     etag: nil,
                                                     fetchedAt: now,
                                                     notFound: false)
                    nextMeta.fetchedAt = now
                    writeMeta(paths.meta, meta: nextMeta)
                    rememberRecommendedApps(cached, at: now)
                    return cached
                }
            }
        }

        recommendedAppsFailureAt = now
        if let cached {
            rememberFailedRecommendedApps(cached, at: now)
            return cached
        }
        return []
    }

    private func fetchRecommendedApps(cachedETag: String?,
                                      cachedURL: String?) async -> RecommendedAppsFetchOutcome? {
        let cachedPrimary = cachedURL != nil && cachedURL == Self.recommendedAppsURLs.first?.absoluteString
        return await withTaskGroup(of: (index: Int, outcome: RecommendedAppsFetchOutcome?).self) { group -> RecommendedAppsFetchOutcome? in
            var receivedNotModified = false
            var primaryDone = false
            var deferredData: RecommendedAppsFetchOutcome?
            for (index, url) in Self.recommendedAppsURLs.enumerated() {
                let etag = url.absoluteString == cachedURL ? cachedETag : nil
                group.addTask {
                    let outcome: RecommendedAppsFetchOutcome?
                    switch await self.fetch(url: url, etag: etag) {
                    case .data(let data, let etag, let responseURL):
                        if let apps = RecommendedAppsConfigValidation.decode(data).apps {
                            outcome = .apps(data: data,
                                            apps: apps,
                                            url: responseURL,
                                            etag: etag)
                        } else {
                            outcome = nil
                        }
                    case .notModified:
                        outcome = .notModified
                    case .notFound, .failure:
                        outcome = nil
                    }
                    return (index, outcome)
                }
            }
            for await (index, outcome) in group {
                if index == 0 {
                    primaryDone = true
                    if cachedPrimary {
                        if let outcome {
                            if case .notModified = outcome {
                                group.cancelAll()
                                return .notModified
                            }
                            group.cancelAll()
                            return outcome
                        }
                        if let deferredData {
                            group.cancelAll()
                            return deferredData
                        }
                        continue
                    }
                }
                guard let outcome else { continue }
                if case .notModified = outcome {
                    receivedNotModified = true
                    continue
                }
                if cachedPrimary && index != 0 {
                    if deferredData == nil { deferredData = outcome }
                    if primaryDone {
                        group.cancelAll()
                        return deferredData
                    }
                    continue
                }
                group.cancelAll()
                return outcome
            }
            if let deferredData { return deferredData }
            return receivedNotModified ? .notModified : nil
        }
    }

    private func recommendedAppsCachePaths() -> (data: URL, meta: URL) {
        let directory = cacheDirectory.appendingPathComponent("RecommendedApps", isDirectory: true)
        return (directory.appendingPathComponent("recommended-apps.json"),
                directory.appendingPathComponent("recommended-apps.meta.json"))
    }

    private func readCachedRecommendedApps(paths: (data: URL, meta: URL)) -> [RecommendedApp]? {
        guard let data = try? Data(contentsOf: paths.data) else { return nil }
        return RecommendedAppsConfigValidation.decode(data).apps
    }

    private func rememberRecommendedApps(_ apps: [RecommendedApp], at date: Date) {
        recommendedAppsCache = (apps, date)
        recommendedAppsFailureAt = nil
    }

    private func rememberFailedRecommendedApps(_ apps: [RecommendedApp], at date: Date) {
        recommendedAppsCache = (apps, date)
    }

    private func storeRecommendedApps(data: Data,
                                      apps: [RecommendedApp],
                                      url: String,
                                      etag: String?,
                                      paths: (data: URL, meta: URL),
                                      now: Date) {
        do {
            try FileManager.default.createDirectory(at: paths.data.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try data.write(to: paths.data, options: .atomic)
            writeMeta(paths.meta, meta: CacheMeta(url: url, etag: etag, fetchedAt: now, notFound: false))
        } catch {
            // Recommended app cache is best-effort; successful fetches still apply in memory.
        }
        rememberRecommendedApps(apps, at: now)
    }

    private func appNameCachePaths() -> (data: URL, meta: URL) {
        let directory = cacheDirectory.appendingPathComponent("AppNames", isDirectory: true)
        return (directory.appendingPathComponent("app-names.json"),
                directory.appendingPathComponent("app-names.meta.json"))
    }

    private func readCachedAppNames(paths: (data: URL, meta: URL)) -> [String: String]? {
        guard let data = try? Data(contentsOf: paths.data) else { return nil }
        return AppNameConfigValidation.decode(data).names
    }

    private func rememberAppNames(_ names: [String: String], at date: Date) {
        appNameCache = (names, date)
        appNameFailureAt = nil
    }

    private func rememberFailedAppNames(_ names: [String: String], at date: Date) {
        appNameCache = (names, date)
    }

    private func storeAppNames(data: Data,
                               names: [String: String],
                               url: String,
                               etag: String?,
                               paths: (data: URL, meta: URL),
                               now: Date) {
        do {
            try FileManager.default.createDirectory(at: paths.data.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try data.write(to: paths.data, options: .atomic)
            writeMeta(paths.meta, meta: CacheMeta(url: url, etag: etag, fetchedAt: now, notFound: false))
        } catch {
            // App name cache is best-effort; successful fetches still apply in memory.
        }
        rememberAppNames(names, at: now)
    }

    private func decodeRuleFile(data: Data, bundleId: String) -> (file: SafetyRuleFile?, error: String?) {
        guard data.count <= Self.maxFileBytes else { return (nil, "rule-too-large") }
        if let error = SafetyRuleValidation.validateRawKeys(data) {
            return (nil, error)
        }
        guard let file = try? JSONDecoder().decode(SafetyRuleFile.self, from: data) else {
            return (nil, "invalid-json")
        }
        if let error = SafetyRuleValidation.validate(file: file, expectedBundleId: bundleId) {
            return (nil, error)
        }
        return (file, nil)
    }

    private func loadSource(_ source: RuleSource,
                            bundleId: String,
                            forceRefresh: Bool) async -> LoadedSafetyRules {
        let memoryKey = "\(source.id.uuidString)|\(bundleId)"
        let now = Date()
        if !forceRefresh,
           let cached = memoryCache[memoryKey],
           now.timeIntervalSince(cached.storedAt) < Self.memoryTTL {
            return cached.rules
        }

        let paths = cachePaths(source: source, bundleId: bundleId)
        let meta = readMeta(paths.meta)
        let cachedRules = readCachedRules(source: source, bundleId: bundleId, paths: paths, meta: meta)

        if !forceRefresh, let meta {
            let age = now.timeIntervalSince(meta.fetchedAt)
            if meta.notFound, age < Self.failureTTL {
                return generic(bundleId: bundleId, sourceName: source.name, error: "not-found-cached")
            }
            if age < Self.successTTL, let cachedRules {
                remember(memoryKey, rules: cachedRules)
                return cachedRules
            }
        }

        guard let url = source.resolvedURL(for: bundleId) else {
            return generic(bundleId: bundleId, sourceName: source.name, error: "invalid-url")
        }

        let result = await fetch(url: url, etag: meta?.etag)
        switch result {
        case .notModified:
            if let cachedRules {
                var nextMeta = meta ?? CacheMeta(url: url.absoluteString, etag: nil, fetchedAt: now, notFound: false)
                nextMeta.fetchedAt = now
                writeMeta(paths.meta, meta: nextMeta)
                remember(memoryKey, rules: cachedRules)
                return cachedRules
            }
            return fallback(bundleId: bundleId,
                            source: source,
                            cachedRules: cachedRules,
                            error: "not-modified-without-cache")

        case .notFound:
            writeMeta(paths.meta, meta: CacheMeta(url: url.absoluteString,
                                                  etag: nil,
                                                  fetchedAt: now,
                                                  notFound: true))
            return generic(bundleId: bundleId, sourceName: source.name, error: "not-found")

        case .data(let data, let etag, let responseURL):
            if let loaded = decodeAndValidate(data: data,
                                              source: source,
                                              bundleId: bundleId,
                                              url: responseURL,
                                              etag: etag,
                                              paths: paths,
                                              now: now) {
                remember(memoryKey, rules: loaded)
                return loaded
            }
            if source.isBuiltIn, let mirror = await fetchMirror(bundleId: bundleId),
               let loaded = decodeAndValidate(data: mirror.data,
                                              source: source,
                                              bundleId: bundleId,
                                              url: mirror.url,
                                              etag: mirror.etag,
                                              paths: paths,
                                              now: now) {
                remember(memoryKey, rules: loaded)
                return loaded
            }
            return fallback(bundleId: bundleId,
                            source: source,
                            cachedRules: cachedRules,
                            error: "invalid-remote-rule")

        case .failure(let message):
            if source.isBuiltIn, let mirror = await fetchMirror(bundleId: bundleId),
               let loaded = decodeAndValidate(data: mirror.data,
                                              source: source,
                                              bundleId: bundleId,
                                              url: mirror.url,
                                              etag: mirror.etag,
                                              paths: paths,
                                              now: now) {
                remember(memoryKey, rules: loaded)
                return loaded
            }
            return fallback(bundleId: bundleId,
                            source: source,
                            cachedRules: cachedRules,
                            error: message)
        }
    }

    private func fallback(bundleId: String,
                          source: RuleSource,
                          cachedRules: LoadedSafetyRules?,
                          error: String) -> LoadedSafetyRules {
        if let cachedRules {
            return LoadedSafetyRules(bundleId: cachedRules.bundleId,
                                     source: .remote,
                                     rules: cachedRules.rules,
                                     updatedAt: cachedRules.updatedAt,
                                     url: cachedRules.url,
                                     error: "stale-cache: \(error)",
                                     sourceNames: [source.name],
                                     errors: [])
        }
        return generic(bundleId: bundleId, sourceName: source.name, error: error)
    }

    private func decodeAndValidate(data: Data,
                                   source: RuleSource,
                                   bundleId: String,
                                   url: String,
                                   etag: String?,
                                   paths: (rule: URL, meta: URL),
                                   now: Date) -> LoadedSafetyRules? {
        guard let file = decodeRuleFile(data: data, bundleId: bundleId).file else { return nil }

        let prefix = String(source.id.uuidString.prefix(8))
        let rules = file.rules.map {
            $0.namespaced(prefix: prefix, sourceId: source.id.uuidString, sourceName: source.name)
        }

        do {
            try FileManager.default.createDirectory(at: paths.rule.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            try data.write(to: paths.rule, options: .atomic)
            writeMeta(paths.meta, meta: CacheMeta(url: url, etag: etag, fetchedAt: now, notFound: false))
        } catch {
            return nil
        }

        return LoadedSafetyRules(bundleId: bundleId,
                                 source: .remote,
                                 rules: rules,
                                 updatedAt: file.updatedAt,
                                 url: url,
                                 error: nil,
                                 sourceNames: [source.name],
                                 errors: [])
    }

    private func fetch(url: URL, etag: String?) async -> FetchResult {
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 5)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("SodaClean/1.0", forHTTPHeaderField: "User-Agent")
        if let etag, !etag.isEmpty {
            request.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else { return .failure("invalid-response") }
            switch http.statusCode {
            case 200:
                guard data.count <= Self.maxFileBytes else { return .failure("rule-too-large") }
                guard let finalURL = http.url,
                      finalURL.scheme?.lowercased() == "https",
                      finalURL.host?.lowercased() == url.host?.lowercased() else {
                    return .failure("redirected-host")
                }
                return .data(data, etag: http.value(forHTTPHeaderField: "ETag"), url: finalURL.absoluteString)
            case 304:
                return .notModified(etag: http.value(forHTTPHeaderField: "ETag") ?? etag)
            case 404:
                return .notFound
            default:
                return .failure("http-\(http.statusCode)")
            }
        } catch {
            return .failure(error.localizedDescription)
        }
    }

    private func fetchMirror(bundleId: String) async -> (data: Data, etag: String?, url: String)? {
        guard let url = URL(string: "\(Self.mirrorBaseURL)/\(bundleId).json") else { return nil }
        guard case .data(let data, let etag, let responseURL) = await fetch(url: url, etag: nil) else {
            return nil
        }
        return (data, etag, responseURL)
    }

    private func cachePaths(source: RuleSource, bundleId: String) -> (rule: URL, meta: URL) {
        let directory = cacheDirectory.appendingPathComponent(source.id.uuidString, isDirectory: true)
        return (directory.appendingPathComponent("\(bundleId).json"),
                directory.appendingPathComponent("\(bundleId).meta.json"))
    }

    private func remember(_ key: String, rules: LoadedSafetyRules) {
        memoryCache[key] = (rules, Date())
    }

    private func generic(bundleId: String,
                         sourceName: String,
                         error: String?,
                         errors: [String] = []) -> LoadedSafetyRules {
        LoadedSafetyRules(bundleId: bundleId,
                          source: .generic,
                          rules: [],
                          updatedAt: nil,
                          url: nil,
                          error: error,
                          sourceNames: [sourceName],
                          errors: errors)
    }

    private func readMeta(_ url: URL) -> CacheMeta? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(CacheMeta.self, from: data)
    }

    private func writeMeta(_ url: URL, meta: CacheMeta) {
        do {
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            let data = try JSONEncoder().encode(meta)
            try data.write(to: url, options: .atomic)
        } catch {
            // Cache metadata is best-effort; a failed write only causes a refetch.
        }
    }

    private func readCachedRules(source: RuleSource,
                                 bundleId: String,
                                 paths: (rule: URL, meta: URL),
                                 meta: CacheMeta?) -> LoadedSafetyRules? {
        guard let data = try? Data(contentsOf: paths.rule) else { return nil }
        guard let file = decodeRuleFile(data: data, bundleId: bundleId).file else { return nil }
        let prefix = String(source.id.uuidString.prefix(8))
        let rules = file.rules.map {
            $0.namespaced(prefix: prefix, sourceId: source.id.uuidString, sourceName: source.name)
        }
        return LoadedSafetyRules(bundleId: bundleId,
                                 source: .remote,
                                 rules: rules,
                                 updatedAt: file.updatedAt,
                                 url: meta?.url,
                                 error: nil,
                                 sourceNames: [source.name],
                                 errors: [])
    }
}
