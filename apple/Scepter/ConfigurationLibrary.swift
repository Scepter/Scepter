import Foundation

/// App 里的一份配置。
struct Configuration: Identifiable, Equatable, Sendable {
    /// 目录名，改名字、换内容都不变。
    let id: String
    let name: String
    let size: Int
    let modified: Date?
    /// 内容的摘要：和扩展正在用的（RunInfo.configDigest）比，不一样就是还没用上。
    let digest: Data
}

/// 所有配置（docs/design/storage.md 第 2 节）。每份一个目录 `configs/<编号>/`：`config.yaml` 是内容，
/// `info.json` 是名字，内核把这份配置的分组选择也存在里面。`current` 写着用哪一份，内核每次读输入时看它。
///
/// 改 `current`、换掉或者删掉 `config.yaml` 要持共享锁：扩展启动、离线预选在同一把锁里读它们。
/// 改动都由 TunnelController 排队，一次只做一件；会阻塞，在 `withBackgroundTime` 里调用。
enum ConfigurationLibrary {
    private static let folder = "configs"
    private static let current = "current"
    private static let info = "info.json"
    private static let selections = "selections.json"
    /// 只有一份配置时的那一份搬到这个编号下。
    private static let migrated = "default"

    private struct Info: Codable {
        var name: String
    }

    // MARK: 读

    struct Listing {
        var items: [Configuration] = []
        var current: String?
        /// 有读不出来的：其余的照样列出来。
        var error: String?
    }

    static func load() throws -> Listing {
        var listing = Listing(current: try currentID())
        for id in try identifiers() {
            do {
                if let item = try read(id) { listing.items.append(item) }
            } catch {
                listing.error = "读不出配置 \(name(of: id))：\(error.localizedDescription)"
            }
        }
        listing.items.sort {
            let order = $0.name.localizedStandardCompare($1.name)
            return order == .orderedSame ? $0.id < $1.id : order == .orderedAscending
        }
        return listing
    }

    static func text(of id: String) throws -> String {
        try AppGroup.configText(Data(contentsOf: file(id)))
    }

    /// 内核现在会读的那个文件，和 `FileSource::shared` 找得一样：没有 `current` 时是目录里直接放的那一份。
    static func currentFile() throws -> URL {
        guard let id = try currentID() else { return try AppGroup.file(AppGroup.configFile) }
        return try file(id)
    }

    /// 导入时的默认名字：文件名去掉扩展名。
    static func name(for source: URL) -> String {
        let name = source.deletingPathExtension().lastPathComponent
        return name.isEmpty ? "配置" : name
    }

    /// 没有重名就是 `name`，有就在后面加序号。
    static func unusedName(_ name: String, among items: [Configuration]) -> String {
        let used = Set(items.map(\.name))
        guard used.contains(name) else { return name }
        return (2...).lazy.map { "\(name) \($0)" }.first { !used.contains($0) }!
    }

    // MARK: 改

    /// 加一份。还没有选中的就选中它。
    static func add(_ source: URL, name: String, gate: LockGate) throws {
        let data = try contents(of: source)
        try sweep()
        // 在旁边建好整个目录再改名：列表里不会出现半份
        let id = UUID().uuidString
        let staged = try directory().appendingPathComponent(".\(id)", isDirectory: true)
        try FileManager.default.createDirectory(at: staged, withIntermediateDirectories: false)
        do {
            try data.write(to: staged.appendingPathComponent(AppGroup.configFile))
            try JSONEncoder().encode(Info(name: name)).write(to: staged.appendingPathComponent(info))
            try SharedLock.run(gate: gate) {
                try move(staged, to: directory(id))
                if try currentID().map({ try !exists(file($0)) }) ?? true { try setCurrent(id) }
            }
        } catch {
            try? FileManager.default.removeItem(at: staged)
            throw error
        }
    }

    /// 换掉一份的内容，名字、分组选择都留着。
    static func replace(_ id: String, with source: URL, gate: LockGate) throws {
        let data = try contents(of: source)
        // 和目标在同一个目录：rename 才是原子的
        let staged = try directory(id).appendingPathComponent(".importing")
        try data.write(to: staged)
        defer { try? FileManager.default.removeItem(at: staged) }
        try SharedLock.run(gate: gate) { try move(staged, to: file(id)) }
    }

    static func select(_ id: String, gate: LockGate) throws {
        try SharedLock.run(gate: gate) {
            guard try exists(file(id)) else { throw scepterError("这份配置已经不在了") }
            try setCurrent(id)
        }
    }

    /// 内核不读名字，不用持锁。
    static func rename(_ id: String, to name: String) throws {
        try JSONEncoder().encode(Info(name: name))
            .write(to: directory(id).appendingPathComponent(info), options: .atomic)
    }

    /// 连同它的分组选择一起删掉。正选中它时改选 `next`，nil 是不选。
    static func delete(_ id: String, next: String?, gate: LockGate) throws {
        try sweep()
        let doomed = try directory().appendingPathComponent(".\(UUID().uuidString)", isDirectory: true)
        try SharedLock.run(gate: gate) {
            if try currentID() == id { try setCurrent(next) }
            try move(directory(id), to: doomed)
        }
        try? FileManager.default.removeItem(at: doomed)
    }

    // MARK: 从只有一份配置的版本升级

    static func needsMigration() -> Bool {
        guard let old = try? AppGroup.file(AppGroup.configFile), let new = try? file(migrated) else { return false }
        return exists(old) && !exists(new)
    }

    /// 把 `config.yaml` 和它的分组选择搬进 `configs/`。中途被杀掉的话下次打开接着做：先写 `current`，最后才搬配置。
    static func migrate(gate: LockGate) throws {
        let defaults = UserDefaults(suiteName: AppGroup.id)
        let imported = defaults?.string(forKey: AppGroup.importedNameKey)
        try SharedLock.run(gate: gate) {
            guard needsMigration() else { return }
            let target = try directory(migrated)
            try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
            let name = imported.map { name(for: URL(fileURLWithPath: $0)) } ?? "默认配置"
            try JSONEncoder().encode(Info(name: name)).write(to: target.appendingPathComponent(info), options: .atomic)
            let saved = try AppGroup.file(selections)
            if exists(saved) { try move(saved, to: target.appendingPathComponent(selections)) }
            try setCurrent(migrated)
            try move(AppGroup.file(AppGroup.configFile), to: file(migrated))
        }
        defaults?.removeObject(forKey: AppGroup.importedNameKey)
    }

    // MARK: 文件

    private static func directory() throws -> URL {
        let url = try AppGroup.file(folder)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private static func directory(_ id: String) throws -> URL {
        try directory().appendingPathComponent(id, isDirectory: true)
    }

    private static func file(_ id: String) throws -> URL {
        try directory(id).appendingPathComponent(AppGroup.configFile)
    }

    /// 点开头的是建到一半、删到一半的。
    private static func identifiers() throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory().path).filter { !$0.hasPrefix(".") }
    }

    private static func read(_ id: String) throws -> Configuration? {
        let url = try file(id)
        guard exists(url) else { return nil }
        let data = try Data(contentsOf: url)
        return Configuration(
            id: id, name: name(of: id), size: data.count,
            modified: try? url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
            digest: configDigest(data)
        )
    }

    /// 没有名字的（比如用 devicectl 推送的）用目录名。
    private static func name(of id: String) -> String {
        guard let data = try? Data(contentsOf: directory(id).appendingPathComponent(info)),
              let info = try? JSONDecoder().decode(Info.self, from: data) else { return id }
        return info.name
    }

    private static func currentID() throws -> String? {
        let url = try AppGroup.file(current)
        guard exists(url) else { return nil }
        let id = try String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !id.isEmpty, !id.hasPrefix("."), !id.contains("/") else { throw scepterError("\(current) 里的配置编号不对") }
        return id
    }

    private static func setCurrent(_ id: String?) throws {
        let url = try AppGroup.file(current)
        if let id {
            try Data(id.utf8).write(to: url, options: .atomic)
        } else {
            try FileManager.default.removeItem(at: url)
        }
    }

    private static func contents(of source: URL) throws -> Data {
        let scoped = source.startAccessingSecurityScopedResource()
        defer { if scoped { source.stopAccessingSecurityScopedResource() } }
        let data = try Data(contentsOf: source)
        _ = try AppGroup.configText(data)
        return data
    }

    /// 清掉上次被杀掉时留下的。改动一次只有一件，这时没有别的在用。
    private static func sweep() throws {
        let root = try directory()
        for name in try FileManager.default.contentsOfDirectory(atPath: root.path) where name.hasPrefix(".") {
            try? FileManager.default.removeItem(at: root.appendingPathComponent(name))
        }
    }

    private static func exists(_ url: URL) -> Bool {
        FileManager.default.fileExists(atPath: url.path)
    }

    /// 目标是文件时原子地换掉它。
    private static func move(_ from: URL, to: URL) throws {
        guard Darwin.rename(from.path, to.path) == 0 else {
            throw scepterError("保存配置失败：\(String(cString: strerror(errno)))")
        }
    }
}
