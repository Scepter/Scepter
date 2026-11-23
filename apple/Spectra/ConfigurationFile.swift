import Foundation

struct ConfigurationFile {
    let name: String
    let size: Int
    let modified: Date?
    let text: String

    static func current() throws -> Self? {
        let url = try AppGroup.file(AppGroup.configFile)
        do {
            let data = try Data(contentsOf: url)
            let name = UserDefaults(suiteName: AppGroup.id)?.string(forKey: AppGroup.importedNameKey)
            return try Self(name: name ?? AppGroup.configFile, size: data.count,
                            modified: url.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate,
                            text: AppGroup.configText(data))
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile {
            return nil
        }
    }

    static func importFile(_ source: URL) throws {
        let scoped = source.startAccessingSecurityScopedResource()
        defer { if scoped { source.stopAccessingSecurityScopedResource() } }
        let data = try Data(contentsOf: source)
        _ = try AppGroup.configText(data)
        let destination = try AppGroup.file(AppGroup.configFile)
        try data.write(to: destination, options: .atomic)
        UserDefaults(suiteName: AppGroup.id)?.set(source.lastPathComponent, forKey: AppGroup.importedNameKey)
    }
}
