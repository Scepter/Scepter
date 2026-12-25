import Foundation

enum AppGroup {
    static let id = "group.com.zayrick.scepter"
    static let providerID = "com.zayrick.scepter.tunnel"
    static let configFile = "config.yaml"
    static let logFile = "scepter.log"
    /// 只有一份配置的版本记的文件名，升级时用一次（`ConfigurationLibrary.migrate`）。
    static let importedNameKey = "importedConfigName"

    static func file(_ name: String) throws -> URL {
        try directory().appendingPathComponent(name)
    }

    /// 配置、日志所在的目录，也是内核的资源目录：规则集的 `path` 相对它（docs/design/rule-set.md 第 6 节）。
    static func directory() throws -> URL {
        guard let directory = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id) else {
            throw scepterError("无法打开共享容器 \(id)")
        }
        // 放在 Library 下：devicectl 只能读写共享容器的 Library，调试时可以直接拉日志、推配置
        let folder = directory.appendingPathComponent("Library/Scepter", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    /// 内核的缓存目录：远程规则集下载到这里（docs/design/rule-set.md 7.2）。系统空间紧张时可能清掉，
    /// 清掉了下次启动隧道时重新下载。和资源目录分开，不进 devicectl 推送的那部分。
    static func cacheDirectory() throws -> URL {
        guard let directory = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: id) else {
            throw scepterError("无法打开共享容器 \(id)")
        }
        let folder = directory.appendingPathComponent("Library/Caches/Scepter", isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    static func configText(_ data: Data) throws -> String {
        guard let text = String(data: data, encoding: .utf8) else {
            throw scepterError("配置需要使用 UTF-8 编码")
        }
        guard !data.contains(0) else { throw scepterError("配置含有 NUL 字节") }
        return text
    }
}

func scepterError(_ message: String) -> NSError {
    NSError(domain: "com.zayrick.scepter", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
}
