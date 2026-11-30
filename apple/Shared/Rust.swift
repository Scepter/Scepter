import Foundation

/// FFI 调用失败：把内核写进 `err` 的说明（调用方交出所有权）做成错误，并释放它。
func rustFailure(_ operation: String, _ detail: UnsafeMutablePointer<CChar>?) -> NSError {
    guard let detail else { return spectraError("\(operation)失败") }
    defer { spectra_string_free(detail) }
    return spectraError("\(operation)失败，\(String(cString: detail))")
}
