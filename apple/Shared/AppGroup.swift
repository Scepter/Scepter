import Foundation

enum AppGroup {
    static let id = "group.com.zayrick.spectra"
    static let providerID = "com.zayrick.spectra.tunnel"
    static let configFile = "config.yaml"
    static let logFile = "spectra.log"
    static let importedNameKey = "importedConfigName"

    static func file(_ name: String) throws -> URL {
        guard let directory = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id) else {
            throw spectraError("无法打开共享容器 \(id)")
        }
        // 放在 Library 下：devicectl 只能读写共享容器的 Library，调试时可以直接拉日志、推配置
        let folder = directory.appendingPathComponent("Library/Spectra", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder.appendingPathComponent(name)
    }

    static func configText(_ data: Data) throws -> String {
        guard let text = String(data: data, encoding: .utf8) else {
            throw spectraError("配置需要使用 UTF-8 编码")
        }
        guard !data.contains(0) else { throw spectraError("配置含有 NUL 字节") }
        return text
    }
}

func spectraError(_ message: String) -> NSError {
    NSError(domain: "com.zayrick.spectra", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
}
