use super::{Route, check, ip, snapshot};
use std::{
    collections::HashSet,
    ffi::c_void,
    io,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use windows::Win32::{
    Foundation::{HANDLE, NO_ERROR, WIN32_ERROR},
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, MibDeleteInstance, NotifyIpInterfaceChange, NotifyRouteChange2,
        NotifyUnicastIpAddressChange,
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC},
};

#[derive(Default)]
struct Removed {
    families: HashSet<(u32, bool)>,
    addresses: HashSet<(u32, IpAddr)>,
}

struct Signal {
    stop: AtomicBool,
    wake: SyncSender<()>,
    // Link deletions must survive event coalescing, including a disconnect
    // immediately followed by reconnect with the same adapter index.
    removed: Mutex<Removed>,
}

pub(crate) struct Monitor {
    signal: Arc<Signal>,
    registrations: Vec<usize>,
    worker: Option<JoinHandle<()>>,
}

impl Monitor {
    pub(crate) fn start_with_reset(
        exclude: Option<u32>,
        update: impl Fn(Vec<Route>, &[u32]) + Send + 'static,
    ) -> io::Result<Self> {
        let (wake, events) = mpsc::sync_channel(1);
        let signal = Arc::new(Signal {
            stop: AtomicBool::new(false),
            wake,
            removed: Mutex::default(),
        });
        let mut this = Self {
            signal: signal.clone(),
            registrations: Vec::new(),
            worker: None,
        };
        // SAFETY: each handle is cancelled before releasing the callback context.
        unsafe {
            this.register(|ctx, handle| {
                NotifyRouteChange2(AF_UNSPEC, Some(route), ctx, false, handle)
            })?;
            this.register(|ctx, handle| {
                NotifyIpInterfaceChange(AF_UNSPEC, Some(interface), Some(ctx), false, handle)
            })?;
            this.register(|ctx, handle| {
                NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address), Some(ctx), false, handle)
            })?;
        }
        // Subscribe before snapshotting; events racing with startup remain queued.
        let mut previous = snapshot(exclude)?;
        update(previous.clone(), &[]);
        this.worker = Some(thread::Builder::new().name("vole-ip-helper".into()).spawn(
            move || {
                let mut retry = false;
                loop {
                    let wait = if retry {
                        Duration::from_secs(1)
                    } else {
                        Duration::from_secs(60)
                    };
                    _ = events.recv_timeout(wait);
                    if signal.stop.load(Ordering::Acquire) {
                        break;
                    }
                    let removed = std::mem::take(
                        &mut *signal
                            .removed
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner),
                    );
                    // A deletion and re-add can collapse to an identical snapshot.
                    // Withdraw only the lost sources before publishing replacements.
                    if !removed.families.is_empty() || !removed.addresses.is_empty() {
                        let before = previous.len();
                        let mut deleted = Vec::new();
                        previous.retain(|r| {
                            if removed.families.contains(&(r.index, r.address.is_ipv6())) {
                                deleted.push(r.index);
                                return false;
                            }
                            !removed.addresses.contains(&(r.index, r.address))
                        });
                        if previous.len() != before {
                            deleted.sort_unstable();
                            deleted.dedup();
                            deleted.retain(|index| !previous.iter().any(|r| r.index == *index));
                            update(previous.clone(), &deleted);
                        }
                    }
                    let current = snapshot(exclude);
                    retry = current.is_err();
                    let current = current.unwrap_or_default();
                    if current != previous {
                        update(current.clone(), &[]);
                        previous = current;
                    }
                }
            },
        )?);
        Ok(this)
    }

    fn register(
        &mut self,
        f: impl FnOnce(*const c_void, *mut HANDLE) -> WIN32_ERROR,
    ) -> io::Result<()> {
        let mut handle = HANDLE::default();
        check(f(Arc::as_ptr(&self.signal).cast(), &mut handle))?;
        self.registrations.push(handle.0 as usize);
        Ok(())
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.signal.stop.store(true, Ordering::Release);
        _ = self.signal.wake.try_send(());
        for raw in self.registrations.drain(..).rev() {
            // SAFETY: cancellation joins callbacks, outside the callback itself.
            if unsafe { CancelMibChangeNotify2(HANDLE(raw as *mut c_void)) } != NO_ERROR {
                // A failed deregistration can still call back. Keep only the
                // inert signal alive; it owns no runtime, network state or apps.
                std::mem::forget(self.signal.clone());
            }
        }
        if let Some(worker) = self.worker.take() {
            _ = worker.join();
        }
    }
}

unsafe extern "system" fn route(
    ctx: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the monitor retains the signal until cancellation completes.
    _ = unsafe { &*ctx.cast::<Signal>() }.wake.try_send(());
}
unsafe extern "system" fn address(
    ctx: *const c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    event: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: same context lifetime as route. Copy the source while IP Helper owns row.
    let signal = unsafe { &*ctx.cast::<Signal>() };
    if !signal.stop.load(Ordering::Acquire)
        && event == MibDeleteInstance
        && let Some(row) = unsafe { row.as_ref() }
        && let Some(address) = ip(&row.Address)
    {
        signal
            .removed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .addresses
            .insert((row.InterfaceIndex, address));
    }
    _ = signal.wake.try_send(());
}
unsafe extern "system" fn interface(
    ctx: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    event: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: same context lifetime as route. IP Helper owns row during the callback.
    let signal = unsafe { &*ctx.cast::<Signal>() };
    if !signal.stop.load(Ordering::Acquire)
        && event == MibDeleteInstance
        && let Some(row) = unsafe { row.as_ref() }
        && matches!(row.Family, AF_INET | AF_INET6)
    {
        signal
            .removed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .families
            .insert((row.InterfaceIndex, row.Family == AF_INET6));
    }
    _ = signal.wake.try_send(());
}
