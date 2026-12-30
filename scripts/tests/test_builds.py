"""Check platform outputs around the external compiler boundary."""

import io
import os
import shlex
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock, patch

from vole_scripts import builds, cli


class BuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for name in ("vole.h", "vole_windows_uwp.h", "module.modulemap"):
            self.write(
                Path("include") / name,
                (builds.CORE_DIR / "include" / name).read_bytes(),
            )
        self.llvm_bin = self.write("llvm/bin/clang-cl.exe").parent
        self.write("llvm/bin/libclang.dll")
        self.enterContext(patch.object(builds, "CORE_DIR", self.root))
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "CARGO_TARGET_DIR": "cache",
                    "LIBCLANG_PATH": str(self.llvm_bin),
                },
                clear=True,
            )
        )
        self.commands = []
        self.enterContext(patch.object(builds, "_run", side_effect=self.compile))
        self.enterContext(
            patch.object(
                builds.blake3,
                "environment",
                side_effect=lambda target, host, env, backend: env,
            )
        )
        self.enterContext(
            patch.object(
                builds,
                "_apple_sdk_path",
                side_effect=lambda sdk, env: f"/sdks/{sdk}.sdk",
            )
        )

    def write(self, relative, data=b"library"):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def compile(self, command, *, env):
        self.commands.append((command, env))
        if command[:2] == ["xcrun", "lipo"]:
            Path(command[-1]).write_bytes(b"universal library")
        elif command[:2] in (["cargo", "build"], ["cargo", "rustc"]):
            target = command[command.index("--target") + 1]
            for name in (
                "vole",
                "vole.exe",
                "vole.dll",
                "vole.dll.lib",
                "vole-windows-vpn-host.exe",
                "vole-windows-session-host.exe",
                "libvole.so",
                "libvole.a",
            ):
                self.write(f"cache/{target}/release/{name}")

    def test_windows_cli_and_ffi_select_their_backends(self):
        with (
            patch.object(builds.platform, "system", return_value="Windows"),
            patch.object(builds, "_windows_architecture", return_value="arm64"),
            patch.object(
                builds, "_windows_msvc_environment", return_value=dict(os.environ)
            ),
        ):
            binary = builds.build_cli()
            self.assertEqual(binary.read_bytes(), b"library")
            cli_command = self.commands[-1][0]
            self.assertEqual(
                cli_command[cli_command.index("--features") + 1], "cli,windows-wintun"
            )
            wintun = builds.build_windows("wintun")
            uwp = builds.build_windows("uwp")
        self.assertEqual(
            {
                p.relative_to(wintun).as_posix()
                for p in wintun.rglob("*")
                if p.is_file()
            },
            {"vole.dll", "vole.dll.lib", "include/vole.h"},
        )
        self.assertEqual(
            {p.relative_to(uwp).as_posix() for p in uwp.rglob("*") if p.is_file()},
            {
                "vole.dll",
                "vole.dll.lib",
                "include/vole.h",
                "include/vole_windows_uwp.h",
                "vole-windows-vpn-host.exe",
                "vole-windows-session-host.exe",
            },
        )
        for output in (wintun, uwp):
            for header in (output / "include").iterdir():
                self.assertEqual(
                    header.read_bytes(),
                    (self.root / "include" / header.name).read_bytes(),
                )
        for (command, _), backend in zip(
            self.commands[1:], ("wintun", "uwp"), strict=True
        ):
            self.assertEqual(
                command[command.index("--features") + 1], f"ffi,windows-{backend}"
            )
            self.assertEqual("--bins" in command, backend == "uwp")
            if backend == "wintun":
                self.assertEqual(command[:2], ["cargo", "rustc"])
                self.assertEqual(
                    command[command.index("--crate-type") + 1], "rlib,cdylib"
                )
            else:
                self.assertEqual(command[:2], ["cargo", "build"])
        for _, env in self.commands[:2]:
            self.assertEqual(env["TARGET_CC"], str(self.llvm_bin / "clang-cl.exe"))
            self.assertEqual(env["LIBCLANG_PATH"], str(self.llvm_bin))
            self.assertNotIn("CFLAGS_aarch64_pc_windows_msvc", env)
            self.assertNotIn("BINDGEN_EXTRA_CLANG_ARGS_aarch64_pc_windows_msvc", env)
            self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", env)
        uwp_env = self.commands[-1][1]
        self.assertEqual(
            uwp_env["CFLAGS_aarch64_pc_windows_msvc"],
            "-DWINAPI_FAMILY=WINAPI_FAMILY_APP -D_WIN32_WINNT=0x0A00",
        )

    def test_linux_cli_and_ffi_select_production_features(self):
        target = "aarch64-unknown-linux-gnu"
        with (
            patch.object(builds.platform, "system", return_value="Linux"),
            patch.object(builds, "native_target", return_value=target),
        ):
            builds.build_cli()
            builds.build_linux()
        self.assertEqual(
            [command[command.index("--features") + 1] for command, _ in self.commands],
            ["cli", "ffi,http-js-quickjs"],
        )
        self.assertEqual(self.commands[1][0][:2], ["cargo", "build"])

    def test_native_musl_cli_selects_a_static_crt_and_keeps_ffi_gnu_only(self):
        for machine in ("x86_64", "aarch64"):
            target = machine + "-unknown-linux-musl"
            with (
                self.subTest(target=target),
                patch.object(builds.platform, "system", return_value="Linux"),
                patch.object(builds.platform, "machine", return_value=machine),
                patch.object(
                    builds.subprocess, "check_output", return_value=f"host: {target}\n"
                ),
                patch.dict(
                    os.environ,
                    {"RUSTFLAGS": "-C debuginfo=1", "RUSTC_WRAPPER": "cache-compiler"},
                ),
            ):
                self.assertEqual(builds.native_target(), target)
                self.assertEqual(
                    builds.build_cli(),
                    self.root / "cache" / target / "release" / "vole",
                )
                with self.assertRaisesRegex(ValueError, "native GNU Rust target"):
                    builds.build_linux()
                with self.assertRaisesRegex(ValueError, "matching native musl"):
                    builds.build_cli(
                        next(item for item in builds.MUSL_TARGETS if item != target)
                    )
            command, env = self.commands[-1]
            self.assertEqual(command[command.index("--target") + 1], target)
            self.assertEqual(command[command.index("--features") + 1], "cli")
            self.assertEqual(
                env["RUSTC_WRAPPER"], str(self.root / "scripts/musl-rustc-wrapper.sh")
            )
            self.assertEqual(env["VOLE_MUSL_RUSTC_WRAPPER"], "cache-compiler")
            prepared = builds._musl_runtime_environment(target, target, env)
            self.assertEqual(prepared["VOLE_MUSL_RUSTC_WRAPPER"], "cache-compiler")
            self.assertEqual(
                env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"),
                [
                    "-C",
                    "debuginfo=1",
                    "-C",
                    "target-feature=+crt-static",
                    "-C",
                    "link-self-contained=no",
                ],
            )

    def test_native_musl_deps_emit_host_wrapper_and_target_link_settings(self):
        target = "aarch64-unknown-linux-musl"
        suffix = "_AARCH64_UNKNOWN_LINUX_MUSL"
        paths = {name + suffix: "/locked" for name in builds.blake3.DEPENDENCY_NAMES}
        exported = self.root / "env"
        with (
            patch.object(builds.platform, "system", return_value="Linux"),
            patch.object(builds, "native_target", return_value=target),
            patch.dict(os.environ, {"RUSTC_WRAPPER": "cache-compiler"}),
            patch.object(
                builds.blake3,
                "environment",
                side_effect=lambda target, host, env, backend: env | paths,
            ),
            redirect_stdout(io.StringIO()),
        ):
            builds.prepare_native_dependencies(target, github_env=exported)
        values = dict(line.split("=", 1) for line in exported.read_text().splitlines())
        self.assertEqual(
            values["RUSTC_WRAPPER"], str(self.root / "scripts/musl-rustc-wrapper.sh")
        )
        self.assertEqual(values["VOLE_MUSL_RUSTC_WRAPPER"], "cache-compiler")
        self.assertIn("target-feature=+crt-static", values["CARGO_ENCODED_RUSTFLAGS"])

    def test_uwp_build_selects_dynamic_crt_and_preserves_cargo_flag_precedence(self):
        target_flags = "CARGO_TARGET_AARCH64_PC_WINDOWS_MSVC_RUSTFLAGS"
        cases = (
            ({}, []),
            ({target_flags: "-C debuginfo=1"}, ["-C", "debuginfo=1"]),
            (
                {target_flags: "--cfg ignored", "RUSTFLAGS": "-C opt-level=2"},
                ["-C", "opt-level=2"],
            ),
            (
                {
                    target_flags: "--cfg ignored",
                    "RUSTFLAGS": "--cfg ignored_too",
                    "CARGO_ENCODED_RUSTFLAGS": '--cfg\x1fvalue="with space"',
                },
                ["--cfg", 'value="with space"'],
            ),
            ({"CARGO_ENCODED_RUSTFLAGS": "", "RUSTFLAGS": "--cfg ignored"}, []),
        )
        for overrides, expected in cases:
            original = dict(os.environ) | overrides
            with (
                self.subTest(overrides=overrides),
                patch.object(builds.platform, "system", return_value="Windows"),
                patch.object(builds, "_windows_architecture", return_value="arm64"),
                patch.object(
                    builds, "_windows_msvc_environment", return_value=original
                ),
            ):
                builds.build_windows("uwp")
                self.assertEqual(
                    self.commands[-1][1]
                    .get("CARGO_ENCODED_RUSTFLAGS", "")
                    .split("\x1f"),
                    [*expected, "-C", "target-feature=-crt-static"],
                )
                self.assertEqual(original, dict(os.environ) | overrides)

    def test_direct_uwp_dependencies_export_crt_and_quickjs_environment(self):
        output = io.StringIO()
        github_env = self.root / "github.env"
        arm64_toolchain = {
            "CC_aarch64_pc_windows_msvc": str(self.llvm_bin / "clang-cl.exe"),
            "CXX_aarch64_pc_windows_msvc": str(self.llvm_bin / "clang-cl.exe"),
            "VOLE_WINDOWS_ARM64_CLANG": str(self.llvm_bin / "clang.exe"),
            "CMAKE_GENERATOR_aarch64_pc_windows_msvc": "Ninja",
            "CMAKE_TOOLCHAIN_FILE_aarch64_pc_windows_msvc": str(
                self.root / "scripts/cmake/windows-arm64.toolchain.cmake"
            ),
        }

        def dependency_environment(target, host, env, backend):
            self.assertEqual((target, host), ("aarch64-pc-windows-msvc",) * 2)
            self.assertEqual(backend, "uwp")
            suffix = "_AARCH64_PC_WINDOWS_MSVC"
            return env | {
                name + suffix: str(self.root / name)
                for name in builds.blake3.DEPENDENCY_NAMES
            }

        with (
            patch.object(builds.platform, "system", return_value="Windows"),
            patch.object(builds, "_windows_architecture", return_value="arm64"),
            patch.object(
                builds,
                "_windows_msvc_environment",
                return_value=dict(os.environ)
                | arm64_toolchain
                | {"CFLAGS_aarch64-pc-windows-msvc": "-DKEEP_FLAG=1"},
            ),
            patch.object(
                builds.blake3, "environment", side_effect=dependency_environment
            ),
            redirect_stdout(output),
        ):
            builds.prepare_native_dependencies(backend="uwp", github_env=github_env)
        self.assertEqual(output.getvalue(), github_env.read_text())
        exported = dict(
            line.split("=", 1) for line in output.getvalue().rstrip("\n").split("\n")
        )
        self.assertEqual(
            exported["CARGO_ENCODED_RUSTFLAGS"], "-C\x1ftarget-feature=-crt-static"
        )
        for name, expected in arm64_toolchain.items():
            self.assertEqual(exported[name], expected)
        self.assertEqual(exported["LIBCLANG_PATH"], str(self.llvm_bin))
        self.assertEqual(exported["TARGET_CC"], str(self.llvm_bin / "clang-cl.exe"))
        self.assertEqual(
            exported["CFLAGS_aarch64-pc-windows-msvc"],
            "-DKEEP_FLAG=1 -DWINAPI_FAMILY=WINAPI_FAMILY_APP -D_WIN32_WINNT=0x0A00",
        )
        self.assertEqual(
            exported["BINDGEN_EXTRA_CLANG_ARGS_aarch64_pc_windows_msvc"],
            "-DWINAPI_FAMILY=WINAPI_FAMILY_APP -D_WIN32_WINNT=0x0A00",
        )

    def test_windows_cargo_environment_matches_uwp_build_environment(self):
        arm64_toolchain = {
            "INCLUDE": r"C:\SDK\Include",
            "LIB": r"C:\SDK\Lib",
            "CC_aarch64_pc_windows_msvc": str(self.llvm_bin / "clang-cl.exe"),
            "CXX_aarch64_pc_windows_msvc": str(self.llvm_bin / "clang-cl.exe"),
            "VOLE_WINDOWS_ARM64_CLANG": str(self.llvm_bin / "clang.exe"),
            "CMAKE_GENERATOR_aarch64_pc_windows_msvc": "Ninja",
            "CMAKE_TOOLCHAIN_FILE_aarch64_pc_windows_msvc": str(
                self.root / "scripts/cmake/windows-arm64.toolchain.cmake"
            ),
        }
        suffix = "_AARCH64_PC_WINDOWS_MSVC"
        blake3_paths = {
            name + suffix: str(self.root / name)
            for name in builds.blake3.DEPENDENCY_NAMES
        }
        with (
            patch.object(builds.platform, "system", return_value="Windows"),
            patch.object(builds, "_windows_architecture", return_value="arm64"),
            patch.object(
                builds,
                "_windows_msvc_environment",
                return_value=dict(os.environ) | arm64_toolchain,
            ),
            patch.object(
                builds.blake3,
                "environment",
                side_effect=lambda target, host, env, backend: env | blake3_paths,
            ),
        ):
            env = builds.windows_cargo_environment("uwp")
        for name, expected in (arm64_toolchain | blake3_paths).items():
            self.assertEqual(env[name], expected)
        self.assertEqual(
            env["CARGO_ENCODED_RUSTFLAGS"], "-C\x1ftarget-feature=-crt-static"
        )
        self.assertEqual(env["LIBCLANG_PATH"], str(self.llvm_bin))
        self.assertEqual(env["TARGET_CC"], str(self.llvm_bin / "clang-cl.exe"))
        self.assertEqual(
            env["CFLAGS_aarch64_pc_windows_msvc"],
            "-DWINAPI_FAMILY=WINAPI_FAMILY_APP -D_WIN32_WINNT=0x0A00",
        )

    def test_windows_requires_native_python(self):
        registry = MagicMock()
        with patch.dict("sys.modules", {"winreg": registry}):
            for processor, architecture, native_python in (
                ("AMD64", "x64", "win-amd64"),
                ("ARM64", "arm64", "win-arm64"),
            ):
                registry.QueryValueEx.return_value = (processor, 0)
                for python_platform in ("win-amd64", "win-arm64", "win32"):
                    with (
                        self.subTest(host=processor, python=python_platform),
                        patch.object(
                            builds.sysconfig,
                            "get_platform",
                            return_value=python_platform,
                        ),
                    ):
                        if python_platform == native_python:
                            self.assertEqual(
                                builds._windows_architecture(), architecture
                            )
                        else:
                            with self.assertRaisesRegex(
                                RuntimeError, "native .* Python"
                            ):
                                builds._windows_architecture()

    def test_windows_cli_rejects_cross_architecture_before_compilation(self):
        for host, target in (
            ("arm64", "x86_64-pc-windows-msvc"),
            ("x64", "aarch64-pc-windows-msvc"),
        ):
            with (
                self.subTest(host=host),
                patch.object(builds.platform, "system", return_value="Windows"),
                patch.object(builds, "_windows_architecture", return_value=host),
                patch.object(builds.subprocess, "run") as run,
                self.assertRaisesRegex(ValueError, "native host architecture"),
            ):
                builds.build_cli(target)
            run.assert_not_called()
        self.assertEqual(self.commands, [])

    def test_windows_msvc_selects_native_host_tools(self):
        for architecture, vc_target, component in (
            ("x64", "amd64", "x86.x64"),
            ("arm64", "arm64", "ARM64"),
        ):

            def configure(
                command,
                *,
                architecture=architecture,
                vc_target=vc_target,
                component=component,
                **kwargs,
            ):
                if "-find" in command:
                    self.assertIn(
                        f"Microsoft.VisualStudio.Component.VC.Tools.{component}",
                        command,
                    )
                    output = "C:\\VS\\vcvarsall.bat\n"
                else:
                    script = Path(command[-1]).read_text()
                    self.assertIn(
                        f'call "C:\\VS\\vcvarsall.bat" {vc_target} >nul', script
                    )
                    output = f"Path=tools\nVSCMD_ARG_HOST_ARCH={architecture}\n"
                return builds.subprocess.CompletedProcess(command, 0, stdout=output)

            with (
                self.subTest(architecture=architecture),
                patch.dict(os.environ, {"PROGRAMFILES(X86)": str(self.root)}),
                patch.object(
                    builds, "_windows_architecture", return_value=architecture
                ),
                patch.object(builds.subprocess, "run", side_effect=configure),
                patch.object(
                    builds.shutil,
                    "which",
                    side_effect=lambda name, **kw: f"tools/{name}",
                ),
            ):
                env = builds._windows_msvc_environment(architecture)
            self.assertEqual(env["VSCMD_ARG_HOST_ARCH"], architecture)
            if architecture == "arm64":
                self.assertEqual(env["CC_aarch64_pc_windows_msvc"], "tools/clang-cl")

    def test_android_uses_matching_api_and_cpp_runtime(self):
        toolchain = self.root / "android ndk/toolchain"
        android_targets = (
            (
                "aarch64-linux-android",
                "arm64-v8a",
                "aarch64-linux-android28",
                "aarch64-linux-android",
            ),
            (
                "armv7-linux-androideabi",
                "armeabi-v7a",
                "armv7a-linux-androideabi28",
                "arm-linux-androideabi",
            ),
            (
                "x86_64-linux-android",
                "x86_64",
                "x86_64-linux-android28",
                "x86_64-linux-android",
            ),
        )
        clang_triples = {target: triple for target, _, triple, _ in android_targets}
        for _, abi, triple, runtime_dir in android_targets:
            for name in (triple + "-clang", triple + "-clang++", "llvm-ar"):
                self.write(toolchain / "bin" / name)
            self.write(
                toolchain / "sysroot/usr/lib" / runtime_dir / "libc++_shared.so",
                abi.encode(),
            )
        with (
            patch.object(builds.platform, "system", return_value="Linux"),
            patch.object(
                builds, "native_target", return_value="x86_64-unknown-linux-gnu"
            ),
            patch.object(builds, "_android_toolchain", return_value=toolchain),
            patch.dict(
                os.environ,
                {"ANDROID_NDK_HOME": str(self.root / "ndk"), "VOLE_ANDROID_API": "28"},
            ),
        ):
            output = builds.build_android()
            with patch.dict(os.environ, {"VOLE_FEATURES": "ffi,http-diagnostics"}):
                builds.build_android()
            with patch.dict(os.environ, {"VOLE_FEATURES": "outbound-socks5"}):
                builds.build_android()
        self.assertEqual(len(self.commands), 9)
        for _, env in self.commands:
            abi = env["VOLE_CMAKE_ANDROID_ABI"]
            self.assertEqual(env["VOLE_CMAKE_ANDROID_API"], "28")
            self.assertEqual((output / abi / "libvole.so").read_bytes(), b"library")
            self.assertEqual(
                (output / abi / "libc++_shared.so").read_bytes(), abi.encode()
            )
        for command, env in self.commands[:3]:
            self.assertEqual(command[:2], ["cargo", "rustc"])
            self.assertEqual(command[command.index("--crate-type") + 1], "rlib,cdylib")
            self.assertEqual(
                command[command.index("--features") + 1], "ffi,http-js-quickjs"
            )
            target = command[command.index("--target") + 1]
            triple = clang_triples[target]
            self.assertEqual(
                env["TARGET_CC"], str(toolchain / "bin" / f"{triple}-clang")
            )
            self.assertEqual(
                shlex.split(env[f"BINDGEN_EXTRA_CLANG_ARGS_{target}"]),
                [f"--target={triple}", f"--sysroot={toolchain / 'sysroot'}"],
            )
        for command, env in self.commands[3:6]:
            self.assertEqual(
                command[command.index("--features") + 1], "ffi,http-diagnostics"
            )
            target = command[command.index("--target") + 1]
            triple = clang_triples[target]
            self.assertEqual(
                env["TARGET_CC"], str(toolchain / "bin" / f"{triple}-clang")
            )
            self.assertEqual(
                shlex.split(env[f"BINDGEN_EXTRA_CLANG_ARGS_{target}"]),
                [f"--target={triple}", f"--sysroot={toolchain / 'sysroot'}"],
            )
        for command, env in self.commands[6:]:
            self.assertEqual(
                command[command.index("--features") + 1], "outbound-socks5"
            )
            target = command[command.index("--target") + 1]
            triple = clang_triples[target]
            self.assertNotIn("TARGET_CC", env)
            self.assertEqual(
                env[f"BINDGEN_EXTRA_CLANG_ARGS_{target}"], f"--target={triple}"
            )

    def test_apple_build_stages_five_slices_from_six_targets(self):
        with patch.object(builds.platform, "system", return_value="Darwin"):
            builds.build_apple()
        work = self.root / "cache/vole-apple"
        self.assertEqual(
            {p.name for p in work.iterdir()},
            {
                "include",
                "ios-device",
                "ios-simulator",
                "macos",
                "tvos-device",
                "tvos-simulator",
            },
        )
        self.assertEqual((work / "macos/libvole.a").read_bytes(), b"universal library")
        self.assertEqual((work / "ios-simulator/libvole.a").read_bytes(), b"library")
        self.assertEqual(
            {p.name for p in (work / "include").iterdir()},
            {"vole.h", "module.modulemap"},
        )
        self.assertEqual(
            sum(command[:2] == ["cargo", "rustc"] for command, _ in self.commands), 6
        )
        self.assertTrue(
            all(
                command[command.index("--features") + 1] == "ffi"
                and command[command.index("--crate-type") + 1] == "rlib,staticlib"
                and "-isysroot /sdks/"
                in env[
                    "BINDGEN_EXTRA_CLANG_ARGS_"
                    + command[command.index("--target") + 1].replace("-", "_")
                ]
                for command, env in self.commands
                if command[:2] == ["cargo", "rustc"]
            )
        )
        self.assertEqual(
            self.commands[-1][0][:2], ["xcodebuild", "-create-xcframework"]
        )

        # macOS CLI and FFI share identical Cargo environment even when an outer
        # MACOSX_DEPLOYMENT_TARGET is present, so release dependencies reuse.
        self.commands.clear()
        with (
            patch.object(builds.platform, "system", return_value="Darwin"),
            patch.object(builds, "native_target", return_value="aarch64-apple-darwin"),
            patch.dict(os.environ, {"MACOSX_DEPLOYMENT_TARGET": "14.0"}),
        ):
            builds.build_cli("aarch64-apple-darwin")
            builds.build_apple_target("aarch64-apple-darwin")
        self.assertEqual(self.commands[0][1], self.commands[1][1])
        self.assertEqual(self.commands[0][1]["MACOSX_DEPLOYMENT_TARGET"], "12.0")

        # Release builds fail closed if an external override tries to set panic=abort.
        with (
            patch.object(builds.platform, "system", return_value="Darwin"),
            patch.dict(os.environ, {"CARGO_PROFILE_RELEASE_PANIC": "abort"}),
            self.assertRaisesRegex(RuntimeError, "panic=unwind"),
        ):
            builds.build_apple_target("aarch64-apple-darwin")

        # A separate runner only has downloaded libraries, not Cargo outputs.
        downloaded = {
            target: self.write(f"incoming/{target}/libvole.a", target.encode())
            for target in builds.APPLE_TARGETS
        }
        self.commands.clear()
        with patch.object(builds.platform, "system", return_value="Darwin"):
            builds.assemble_apple(downloaded)
        self.assertEqual(
            [command[:2] for command, _ in self.commands],
            [["xcrun", "lipo"], ["xcodebuild", "-create-xcframework"]],
        )
        self.assertEqual(
            (work / "ios-simulator/libvole.a").read_bytes(), b"aarch64-apple-ios-sim"
        )

    def test_apple_preserves_production_override_and_rejects_test_features(self):
        with (
            patch.object(builds.platform, "system", return_value="Darwin"),
            patch.dict(os.environ, {"VOLE_FEATURES": "ffi,controller"}),
        ):
            builds.build_apple_target("aarch64-apple-ios")
        command = self.commands[-1][0]
        self.assertEqual(command[command.index("--features") + 1], "ffi,controller")
        self.commands.clear()
        with (
            patch.object(builds.platform, "system", return_value="Darwin"),
            patch.dict(os.environ, {"VOLE_FEATURES": "ffi,interop-test"}),
            self.assertRaisesRegex(RuntimeError, "test-only features"),
        ):
            builds.build_apple_target("aarch64-apple-ios")
        self.assertEqual(self.commands, [])

    def test_ndk_selection_uses_latest_installed_stable_revision(self):
        for version in ("30.2.9", "30.2.10", "30.10.1", "30.99.1-beta1"):
            folder = version.removesuffix("-beta1")
            self.write(
                f"sdk/ndk/{folder}/source.properties",
                f"Pkg.Revision = {version}\n".encode(),
            )
        with patch.dict(os.environ, {"ANDROID_HOME": str(self.root / "sdk")}):
            self.assertEqual(builds._android_ndk_home(), self.root / "sdk/ndk/30.10.1")


class BuildCliTests(unittest.TestCase):
    def test_arguments_reach_each_platform_builder(self):
        for platform in ("cli", "apple", "android", "windows", "linux"):
            args = ["build", platform]
            positional = ()
            if platform == "cli":
                args += ["--target", "aarch64-apple-darwin", "--profile", "debug"]
                positional = ("aarch64-apple-darwin", "debug")
            elif platform == "windows":
                args += ["--backend", "wintun"]
                positional = ("wintun",)
            with (
                self.subTest(platform=platform),
                patch.object(cli, "build_" + platform) as build,
            ):
                self.assertEqual(cli.main(args), 0)
            build.assert_called_once_with(*positional)
