//! Current-process memory footprint, sampled on an explicit Controller request.

/// Current process physical/private memory bytes, or unavailable.
/// No process enumeration or retained history.
pub(crate) fn current_bytes() -> Option<u64> {
    platform_memory_bytes()
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn parse_proc_kib_field(data: &str, field: &str) -> Option<u64> {
    let line = data.lines().find_map(|line| line.strip_prefix(field))?;
    let mut fields = line.split_ascii_whitespace();
    let kib = fields.next()?.parse::<u64>().ok()?;
    if fields.next()? != "kB" || fields.next().is_some() {
        return None;
    }
    kib.checked_mul(1024)
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn parse_smaps_rollup_pss(data: &str) -> Option<u64> {
    parse_proc_kib_field(data, "Pss:").filter(|&bytes| bytes > 0)
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn parse_status_fallback(data: &str, prefer_private: bool) -> Option<u64> {
    if prefer_private && let Some(anon) = parse_proc_kib_field(data, "RssAnon:") {
        let shmem = parse_proc_kib_field(data, "RssShmem:").unwrap_or(0);
        return Some(anon.saturating_add(shmem));
    }
    parse_proc_kib_field(data, "VmRSS:")
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_proc_prefix(path: &str) -> Option<String> {
    use std::io::Read;
    let mut data = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(16 * 1024)
        .read_to_string(&mut data)
        .ok()?;
    Some(data)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn platform_memory_bytes() -> Option<u64> {
    if let Some(rollup) = read_proc_prefix("/proc/self/smaps_rollup")
        && let Some(pss) = parse_smaps_rollup_pss(&rollup)
    {
        return Some(pss);
    }
    let status = read_proc_prefix("/proc/self/status")?;
    parse_status_fallback(&status, cfg!(target_os = "android"))
}

#[cfg(target_vendor = "apple")]
#[repr(C)]
struct TaskVmInfoRev0 {
    virtual_size: libc::mach_vm_size_t,
    region_count: libc::integer_t,
    page_size: libc::integer_t,
    resident_size: libc::mach_vm_size_t,
    resident_size_peak: libc::mach_vm_size_t,
    device: libc::mach_vm_size_t,
    device_peak: libc::mach_vm_size_t,
    internal: libc::mach_vm_size_t,
    internal_peak: libc::mach_vm_size_t,
    external: libc::mach_vm_size_t,
    external_peak: libc::mach_vm_size_t,
    reusable: libc::mach_vm_size_t,
    reusable_peak: libc::mach_vm_size_t,
    purgeable_volatile_pmap: libc::mach_vm_size_t,
    purgeable_volatile_resident: libc::mach_vm_size_t,
    purgeable_volatile_virtual: libc::mach_vm_size_t,
    compressed: libc::mach_vm_size_t,
    compressed_peak: libc::mach_vm_size_t,
    compressed_lifetime: libc::mach_vm_size_t,
    phys_footprint: libc::mach_vm_size_t,
}

#[cfg(target_vendor = "apple")]
fn platform_memory_bytes() -> Option<u64> {
    // TASK_VM_INFO rev0 exposes `phys_footprint` (Activity Monitor / Jetsam footprint)
    // across macOS, iOS, and tvOS without depending on newer SDK-only tail fields.
    const TASK_VM_INFO: libc::task_flavor_t = 22;
    unsafe extern "C" {
        static mach_task_self_: libc::mach_port_t;
    }
    let mut info = std::mem::MaybeUninit::<TaskVmInfoRev0>::zeroed();
    let expected =
        (std::mem::size_of::<TaskVmInfoRev0>() / std::mem::size_of::<libc::natural_t>()) as u32;
    let mut count = expected;
    // SAFETY: our own task port, correctly sized/aligned writable Mach ABI storage.
    let result = unsafe {
        libc::task_info(
            mach_task_self_,
            TASK_VM_INFO,
            info.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if result != 0 || count < expected {
        return None;
    }
    // SAFETY: successful task_info initialized all `expected` words of TaskVmInfoRev0.
    Some(unsafe { info.assume_init() }.phys_footprint)
}

#[cfg(windows)]
#[repr(C)]
struct CountersEx {
    size: u32,
    page_fault_count: u32,
    peak_working_set: usize,
    working_set: usize,
    quota_peak_paged_pool: usize,
    quota_paged_pool: usize,
    quota_peak_non_paged_pool: usize,
    quota_non_paged_pool: usize,
    pagefile: usize,
    peak_pagefile: usize,
    private_usage: usize,
}

#[cfg(windows)]
fn platform_memory_bytes() -> Option<u64> {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut CountersEx,
            size: u32,
        ) -> i32;
    }
    let mut counters = std::mem::MaybeUninit::<CountersEx>::zeroed();
    let size = std::mem::size_of::<CountersEx>() as u32;
    // SAFETY: own pseudo-handle; the API writes to the supplied sized PROCESS_MEMORY_COUNTERS_EX.
    unsafe { (*counters.as_mut_ptr()).size = size };
    // SAFETY: no external PID or handle lifetime; valid initialized ABI storage.
    let result =
        unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), counters.as_mut_ptr(), size) };
    if result == 0 {
        return None;
    }
    // SAFETY: the successful API call populated PROCESS_MEMORY_COUNTERS_EX.
    u64::try_from(unsafe { counters.assume_init() }.private_usage).ok()
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
fn platform_memory_bytes() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(any(target_os = "linux", target_vendor = "apple", windows))]
    fn current_process_has_memory_footprint() {
        assert!(current_bytes().is_some_and(|bytes| bytes > 0));
    }

    #[test]
    #[cfg(target_vendor = "apple")]
    fn apple_task_vm_info_rev0_layout_matches_mach_abi() {
        assert_eq!(std::mem::size_of::<TaskVmInfoRev0>(), 152);
        assert_eq!(std::mem::offset_of!(TaskVmInfoRev0, phys_footprint), 144);
    }

    #[test]
    #[cfg(windows)]
    fn windows_counters_ex_layout_matches_psapi_abi() {
        let expected_offset = 8 + 8 * std::mem::size_of::<usize>();
        let expected_size = expected_offset + std::mem::size_of::<usize>();
        assert_eq!(
            std::mem::offset_of!(CountersEx, private_usage),
            expected_offset
        );
        assert_eq!(std::mem::size_of::<CountersEx>(), expected_size);
    }

    #[test]
    fn parses_smaps_rollup_pss_and_rejects_invalid_lines() {
        let sample = "\
55f6f7a00000-7fff9321b000 ---p 00000000 00:00 0          [rollup]
Rss:              220000 kB
Pss:               34560 kB
Pss_Dirty:         24000 kB
";
        assert_eq!(parse_smaps_rollup_pss(sample), Some(34_560 * 1024));
        assert_eq!(parse_smaps_rollup_pss("Pss: 0 kB\n"), None);
        assert_eq!(parse_smaps_rollup_pss("Pss: 12 B\n"), None);
        assert_eq!(parse_smaps_rollup_pss("Pss: 12 kB extra\n"), None);
        assert_eq!(
            parse_smaps_rollup_pss("Pss: 18446744073709551615 kB\n"),
            None
        );
    }

    #[test]
    fn status_fallback_prefers_private_on_android_and_rss_on_linux() {
        let status = "\
VmRSS:\t215000 kB
RssAnon:\t24000 kB
RssFile:\t190000 kB
RssShmem:\t1000 kB
";
        assert_eq!(parse_status_fallback(status, true), Some(25_000 * 1024));
        assert_eq!(parse_status_fallback(status, false), Some(215_000 * 1024));

        let anon_only = "VmRSS:\t200000 kB\nRssAnon:\t24000 kB\n";
        assert_eq!(parse_status_fallback(anon_only, true), Some(24_000 * 1024));

        let legacy_kernel = "VmRSS:\t42000 kB\n";
        assert_eq!(
            parse_status_fallback(legacy_kernel, true),
            Some(42_000 * 1024)
        );
    }
}
