import Foundation

struct ConfigurationFile {
    let name: String
    let size: Int
    let modified: Date?
    let text: String
    /// 内容的摘要：和扩展正在用的（RunInfo.configDigest）比，不一样就是新配置下次启动使用。
    let digest: Data

    static func current() throws -> Self? {
        let url = try AppGroup.file(AppGroup.configFile)
        do {
            let data = try Data(contentsOf: url)
            let name = UserDefaults(suiteName: AppGroup.id)?.string(forKey: AppGroup.importedNameKey)
            return try Self(name: name ?? AppGroup.configFile, size: data.count,
                            modified: url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
                            text: AppGroup.configText(data), digest: configDigest(data))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return nil
        }
    }

    /// 导入配置。读文件、写临时文件在后台线程；只有最后的替换持共享锁：扩展启动时在同一把锁里读配置和选择，
    /// 离线预选在锁里核对配置有没有换过（docs/design/groups.md 第 7 节）。
    /// 由 TunnelController 排队调用：几次导入按顺序生效，启动等它们完成。
    @MainActor
    static func importFile(_ source: URL) async throws {
        let result = await withBackgroundTime { gate in
            let scoped = source.startAccessingSecurityScopedResource()
            defer { if scoped { source.stopAccessingSecurityScopedResource() } }
            let data = try Data(contentsOf: source)
            _ = try AppGroup.configText(data)
            let destination = try AppGroup.file(AppGroup.configFile)
            // 每次导入自己的临时文件，和目标在同一个目录（rename 才是原子的）
            let staged = try AppGroup.file(".\(UUID().uuidString).importing")
            try data.write(to: staged, options: .withoutOverwriting)
            defer { try? FileManager.default.removeItem(at: staged) }
            try SharedLock.run(gate: gate) {
                guard rename(staged.path, destination.path) == 0 else {
                    throw spectraError("替换配置失败：\(String(cString: strerror(errno)))")
                }
            }
        }
        try result.get()
        UserDefaults(suiteName: AppGroup.id)?.set(source.lastPathComponent, forKey: AppGroup.importedNameKey)
    }
}
