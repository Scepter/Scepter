#!/bin/sh
# 编译内核的 iOS 静态库：target/aarch64-apple-ios/<profile>/libspectra_ffi.a
# Xcode 的 preBuild 会调用它；也可以手动跑。只有真机（模拟器没有 Network Extension）。
# Xcode 固定用 release，因为 Debug 和 Release 配置都链接 release 目录。
#   apple/build-rust.sh          # release
#   PROFILE=debug apple/build-rust.sh
set -eu
cd "$(dirname "$0")/.."

# Xcode 里跑时 PATH 里没有 cargo
export PATH="$HOME/.cargo/bin:$PATH"
# Xcode 设的这些变量会让 build.rs、过程宏这些主机上的代码按 iOS 编译
unset SDKROOT PLATFORM_NAME IPHONEOS_DEPLOYMENT_TARGET TARGETED_DEVICE_FAMILY

PROFILE="${PROFILE:-release}"
if [ "$PROFILE" = release ]; then
    cargo build --release -p spectra-ffi --target aarch64-apple-ios --target-dir "$PWD/target"
else
    cargo build -p spectra-ffi --target aarch64-apple-ios --target-dir "$PWD/target"
fi
