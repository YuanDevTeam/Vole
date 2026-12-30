# 编译与发布

在 Vole 根目录执行。需要 Rust、uv、Git、C/C++、CMake、Perl 和 libclang，以及对应平台工具链。
Linux 自动准备原生依赖还需要 curl、zip、unzip 和 tar。

```sh
uv run --project scripts --locked vole-scripts build cli
uv run --project scripts --locked vole-scripts build cli --profile debug
uv run --project scripts --locked vole-scripts build cli --target aarch64-apple-darwin
uv run --project scripts --locked vole-scripts build apple
uv run --project scripts --locked vole-scripts build android
uv run --project scripts --locked vole-scripts build linux
uv run --project scripts --locked vole-scripts build windows --backend wintun
uv run --project scripts --locked vole-scripts build windows --backend uwp
```

CLI 默认构建当前宿主的 Release，Windows 固定 Wintun；Windows FFI 默认 UWP。
脚本输出产物路径，编译失败直接返回失败。
Windows 的构建和验证只允许宿主原生架构：x64 使用 x64 Python、MSVC 与产物，
ARM64 使用 ARM64 Python、MSVC 与产物，不跨架构编译或通过模拟运行验证。
Windows 需先安装本架构的 Python 并加入 `PATH`；为上述 `uv run` 增加 `--python python`
可明确使用该解释器。脚本拒绝非原生 Python 和不同架构的 Windows 目标。

| 目标 | 工具链与输出 |
| --- | --- |
| CLI | Linux GNU／musl、macOS、Windows 的 amd64、arm64，输出到 `target/<triple>/<profile>/vole[.exe]` |
| Apple FFI | macOS/Xcode；`dist/apple/LibVole.xcframework`，iOS/tvOS ARM64 真机及模拟器、macOS universal 共五切片 |
| Android FFI | macOS/Linux + NDK 30；`dist/android/<abi>`，ARM64、ARMv7、x86_64 的 `libvole.so` 与匹配的 `libc++_shared.so` |
| Linux FFI | 原生 GNU 工具链；`dist/linux/<architecture>` 的静态库、动态库和头文件 |
| Windows FFI | 原生 Visual Studio C++；`dist/windows/<architecture>/<backend>` 的 DLL/import library 和头文件；UWP 另含两个 host 程序 |

Apple 构建的部署目标统一为 iOS 15.0、macOS 12.0、tvOS 17.0（含真机与模拟器）。
旧系统运行支持需用相应系统版本验证。原生消费者需链接 libc++，module map
已声明。Windows ARM64 还需要 LLVM 与 Ninja。
Android 优先使用 `ANDROID_NDK_HOME`，否则在 `ANDROID_HOME/ndk` 中选择 NDK 30 的最新已安装正式版。
`VOLE_ANDROID_NDK_VERSION` 可指定版本，`VOLE_ANDROID_API` 默认 26（Android 8.0）。
`CARGO_TARGET_DIR` 按 Cargo 约定覆盖中间产物目录；其余本地覆盖见 `builds.py`。

Apple FFI 与 CLI、Android FFI、Linux CLI 和 FFI、Windows CLI、Wintun FFI 和 UWP FFI
均通过 `libquickjs-ng-sys` 0.14.0 从源码编译 QuickJS-NG 0.18.0 静态库作为统一 JS 运行时。
Apple 使用对应平台 SDK 的 Clang 与 `-isysroot` 生成绑定和编译静态库；
Android 使用 NDK Clang 编译 C 源码，宿主需要 `libclang` 生成 Rust 绑定。
Linux 需要 `clang` 和 `libclang`。Windows 需要同架构 LLVM 的 `clang-cl.exe` 和
`libclang.dll`，可将 `LIBCLANG_PATH` 指向包含这两个文件的 LLVM 目录。
UWP 的 C 编译与绑定生成使用 `WINAPI_FAMILY=WINAPI_FAMILY_APP` 和
`_WIN32_WINNT=0x0A00`。

所有编译入口自动准备官方 BLAKE3 1.8.9 C 静态库。`native/blake3/vcpkg.json`
锁定正式 vcpkg registry/port 和 BLAKE3 版本。Linux musl 构建校验同版本官方源码的
SHA-512，直接运行上游 CMake。其他目标使用 vcpkg bootstrap 和 install。
首次准备使用宿主网络及用户缓存。默认缓存位于 macOS 的
`~/Library/Caches/vole/native`、Linux 的 `$XDG_CACHE_HOME/vole/native`
（未设置时为 `~/.cache/vole/native`）、Windows 的 `%LOCALAPPDATA%/vole/native`，
可用 `VOLE_NATIVE_CACHE_DIR` 覆盖。第三方源、工具、头文件和静态库留在依赖缓存，
不加入仓库或发布归档。自有 triplet 为 C 符号设置 `vole_c_` 编译宏；官方 port 和源码不改。
Apple 使用对应 SDK 和上述最低版本，Android 使用同一 NDK/API，Windows 区分
Windows/WindowsStore；Wintun 使用静态 CRT，UWP 的 Rust、BoringSSL、BLAKE3 和
QuickJS-NG 统一使用动态 CRT。UWP 宿主安装包负责声明并部署对应架构的
Visual C++ Runtime 依赖；各目标安装目录独立。

直接执行 Cargo 时可先准备宿主依赖：

```sh
uv run --project scripts --locked vole-scripts deps
```

该命令打印两个目标后缀环境变量；在当前 shell 中设置后执行 Cargo。
Windows 在原生 MSVC 开发者 shell 中按目标选择 `deps --backend uwp` 或
`deps --backend wintun`，将全部输出变量设到同一 shell 再执行 Cargo。
LLVM 路径和带目标后缀的参数用于 QuickJS-NG C 编译和绑定生成；ARM64 同时输出
LLVM 与 Ninja 的 CMake 工具链变量。UWP 还通过 `CARGO_ENCODED_RUSTFLAGS` 选择动态 CRT。
CI 使用 `deps --github-env "$GITHUB_ENV"` 自动传给后续步骤。
显式提供 `VOLE_BLAKE3_INCLUDE_DIR_<TARGET>` 与 `VOLE_BLAKE3_LIB_DIR_<TARGET>`
可复用已准备的同目标 namespaced 静态包；`<TARGET>` 为大写 Rust target，连字符改成下划线。
无后缀的两变量仅在宿主原生构建有效。缺少一项或路径无效直接失败，不回退到其他架构。
平台构建命令本身不需要手工设置这些变量。

## 发布

`main` push 运行 [Tests workflow](../.github/workflows/test.yml) 的 Linux Debug、Release 和 Quality 三项检查。
[Release workflow](../.github/workflows/release.yml) 通过手动运行或推送 `vX.Y.Z` 标签触发
[Release build](../.github/workflows/release-build.yml)，构建和汇总全部十六个归档。
手动运行的归档可从 Artifacts 下载。标签必须与 Cargo 包版本完全匹配，全部归档通过校验后发布到 GitHub Releases。

PR 最多运行五个 job。Linux 运行 Debug 和 Quality。普通 PR 执行代表性 feature 检查，依赖或 feature 合约变更以及
`main` push 执行全量检查。Apple 在 ARM64 runner 上仅构建 macOS FFI 静态库。Windows ARM64
仅构建 UWP FFI 和宿主，并检查 UWP COM 生命周期。
Android 按相关文件改动独立构建三种 ABI。
CI 使用最新稳定 Python 3 和 uv。`actions/setup-python` 安装系统解释器，
`astral-sh/setup-uv` 使用默认版本选择。脚本通过系统解释器运行锁定的项目依赖。
CLI 构建后执行 `-h/-v/-t` 检查。发布矩阵按平台与架构合并为 7 个并行构建 job（外加 Apple XCFramework 汇总和最终 16 归档汇总）：
- Linux 按 `amd64`/`arm64` 各用一个原生 runner，先相邻编译 glibc CLI 与 FFI（复用全部依赖与 BLAKE3 静态包缓存），再复用同一 `CARGO_HOME`、独立 `target-musl` 缓存与缓存的 `rust:1-alpine` 工具链镜像构建 musl 静态 CLI（打包前检查 ELF 没有动态解释器和共享库依赖，再执行 CLI 冒烟检查）。
- Windows 按 `amd64`/`arm64` 各用一个同架构 runner，先后编译 Wintun CLI、Wintun FFI（复用全部 Wintun 依赖）与 UWP FFI（复用宿主过程宏、toolchain 与 BLAKE3 缓存），每个 job 的 runner、Python、工具链和验证产物必须同架构；UWP 的 COM 回归只加载当前 job 构建的 DLL。ARM64 MSVC 使用原生 `vcvarsall arm64`，不使用 `amd64_arm64` 交叉工具链。
- Android 在单个 Linux runner 上编译三种 ABI 的 `cdylib` FFI。
- Apple 使用三个 Apple Silicon job：`Apple macOS` 按架构相邻编译 CLI 与 FFI 静态库（其中 `x86_64` CLI 通过 Rosetta 冒烟），`Apple iOS & tvOS` 在同一 runner 上依次编译四个移动与电视端静态库，`FFI Apple` 汇总六个静态库并将 macOS 两个架构合并为一个切片，生成并打包五切片 XCFramework。Apple CI 通过 `setup-xcode` 在 `xcode-27` 镜像上选择最新正式版。
- Apple（`rlib,staticlib`）、Android 与 Windows Wintun（`rlib,cdylib`）通过 `cargo rustc --crate-type` 保留 `rlib` 以与 CLI 共享同一 LTO 依赖产物并跳过未分发的 `cdylib`/`staticlib`；Linux FFI（同时分发 `staticlib` 与 `cdylib`）及 Windows UWP（`--lib --bins`）沿用 `cargo build`。
CI 的依赖来源检查见 [TLS 依赖](../docs/tls-dependencies.md)。

| 归档 | 内容 |
| --- | --- |
| `vole-{linux,darwin}-{amd64,arm64}.gz` | 单个 CLI 可执行文件 |
| `vole-linux-{amd64,arm64}-musl.gz` | 静态链接 musl 的 Linux CLI |
| `vole-windows-{amd64,arm64}.zip` | `vole.exe`，Wintun 后端 |
| `vole-ffi-apple.tar.gz` | XCFramework，含 headers/module maps |
| `vole-ffi-android.tar.gz` | 三种 ABI 的核心库、C++ runtime 和 C 头文件 |
| `vole-ffi-linux-{amd64,arm64}.tar.gz` | `libvole.so`、`libvole.a` 和 C 头文件 |
| `vole-ffi-windows-{wintun,uwp}-{amd64,arm64}.zip` | `vole.dll`、`vole.dll.lib` 和 C 头文件；UWP 另含 Provider Host、Session Host |

公共 C 接口由 `vole.h` 提供；UWP 另附 `vole_windows_uwp.h`，声明 Windows 安装包桥接接口。
文件名不带版本号，不附带 checksums 或 `wintun.dll`。
发布脚本不收集许可证；CLI、FFI、XCFramework 与归档不额外内嵌或打包许可证内容。

Linux/macOS 的 CLI 使用 gzip 单文件归档，解压后需设置执行权限。下载匹配系统与架构的
归档后执行（以 Linux amd64 为例）：

```sh
gzip -dc vole-linux-amd64.gz > vole
chmod +x vole
./vole -v
```

本地可在包含 `.git` 目录的克隆中复用 Linux musl 发布构建。示例为 ARM64。

```sh
docker buildx build --pull --platform linux/arm64 --file scripts/musl-release.Dockerfile \
  --build-arg RUST_TARGET=aarch64-unknown-linux-musl \
  --output type=local,dest=dist/release/cli-linux-arm64-musl .
```

发布入口为 `python -m vole_scripts.release`，参数见 `--help`；
`build-apple-target` 构建单个 Apple 静态库，`assemble-apple --inputs <目录> --output <目录>`
从 `<inputs>/<Rust target>/libvole.a` 汇总六个目标并打包，不重复编译。
`--tag` 省略时读取 `VOLE_RELEASE_TAG`。本地可在不设置 tag 的情况下验证打包。
`builds.py` 负责平台编译，`release.py` 负责打包与汇总。

CLI 参数见 [CLI](../docs/cli.md)，测试命令见 [tests](../tests/README.md)。
