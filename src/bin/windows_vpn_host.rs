#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod app {
    use windows::{
        ApplicationModel::Core::{
            CoreApplication, CoreApplicationView, IFrameworkView, IFrameworkView_Impl,
            IFrameworkViewSource, IFrameworkViewSource_Impl,
        },
        UI::Core::CoreWindow,
        Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
        core::{Ref, Result, implement},
    };

    #[implement(IFrameworkViewSource)]
    struct ViewSource;

    impl IFrameworkViewSource_Impl for ViewSource_Impl {
        fn CreateView(&self) -> Result<IFrameworkView> {
            Ok(View.into())
        }
    }

    #[implement(IFrameworkView)]
    struct View;

    impl IFrameworkView_Impl for View_Impl {
        fn Initialize(&self, application_view: Ref<CoreApplicationView>) -> Result<()> {
            _ = application_view.ok()?;
            Ok(())
        }

        fn SetWindow(&self, window: Ref<CoreWindow>) -> Result<()> {
            window.ok()?.Activate()
        }

        fn Load(&self, _entry_point: &windows::core::HSTRING) -> Result<()> {
            Ok(())
        }

        fn Run(&self) -> Result<()> {
            Ok(())
        }

        fn Uninitialize(&self) -> Result<()> {
            Ok(())
        }
    }

    pub fn run() -> Result<()> {
        unsafe { RoInitialize(RO_INIT_MULTITHREADED)? };
        let source: IFrameworkViewSource = ViewSource.into();
        let result = CoreApplication::Run(&source);
        unsafe { RoUninitialize() };
        result
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match app::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            // Keep host errors distinct from CoreApplication::Exit's code 1.
            eprintln!("Windows VPN host failed: {error}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("vole-windows-vpn-host is only available on Windows");
}
