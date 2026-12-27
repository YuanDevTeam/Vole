//! Android-only JNI adapter for registering `VpnService.protect`.
//!
//! The JSON Invoke API remains the only business interface. Android needs one
//! additional out-of-band capability because a callback cannot be represented
//! in JSON: a runtime-local controller that protects TUN-instance outbound
//! socket file descriptors before they connect.

use std::{
    cell::Cell,
    ffi::{c_char, c_void},
    io,
    mem::transmute,
    ptr,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicI64, Ordering},
    },
};

use crate::dialer::{ConnectionOwnerUid, SocketProtector};
use tokio_util::sync::CancellationToken;

use crate::invoke::{
    MAX_INVOKE_BYTES, invalidate_bound_android_socket_protector, invoke_owned_bytes,
    is_runtime_thread, replace_android_socket_protector, runtime_thread_response,
    update_bound_android_socket_protector,
};

type JniEnv = *mut c_void;
type JavaVm = *mut c_void;
type JObject = *mut c_void;
type JByteArray = JObject;
type JMethodId = *mut c_void;
type JInt = i32;
type JLong = i64;
type JSize = i32;
type JBoolean = u8;

const JNI_VERSION_1_6: JInt = 0x0001_0006;
const JNI_OK: JInt = 0;
const JNI_EDETACHED: JInt = -2;
const JNI_ERR: JInt = -1;
const JNI_FALSE: JBoolean = 0;
const JNI_TRUE: JBoolean = 1;

// JNINativeInterface function-table indices from the JNI specification.
const JNI_FIND_CLASS: usize = 6;
const JNI_EXCEPTION_OCCURRED: usize = 15;
const JNI_EXCEPTION_CLEAR: usize = 17;
const JNI_NEW_GLOBAL_REF: usize = 21;
const JNI_DELETE_GLOBAL_REF: usize = 22;
const JNI_DELETE_LOCAL_REF: usize = 23;
const JNI_GET_OBJECT_CLASS: usize = 31;
const JNI_IS_INSTANCE_OF: usize = 32;
const JNI_GET_METHOD_ID: usize = 33;
const JNI_CALL_BOOLEAN_METHOD_A: usize = 39;
const JNI_CALL_INT_METHOD_A: usize = 51;
const JNI_GET_ARRAY_LENGTH: usize = 171;
const JNI_NEW_BYTE_ARRAY: usize = 176;
const JNI_GET_BYTE_ARRAY_REGION: usize = 200;
const JNI_SET_BYTE_ARRAY_REGION: usize = 208;

// JNIInvokeInterface indices.
const JVM_ATTACH_CURRENT_THREAD: usize = 4;
const JVM_DETACH_CURRENT_THREAD: usize = 5;
const JVM_GET_ENV: usize = 6;

static JAVA_VM: OnceLock<usize> = OnceLock::new();
static NEXT_BOUND_REGISTRATION: AtomicI64 = AtomicI64::new(1);

#[derive(Clone, Copy)]
enum WorkerAttachment {
    OutsideRuntime,
    Unattached,
    Attached(usize),
}

thread_local! {
    // Android expands `thread_local!` through OS-key TLS, which triggers a
    // false positive even though the initializer already uses `const { ... }`.
    #[allow(clippy::missing_const_for_thread_local)]
    static WORKER_ATTACHMENT: Cell<WorkerAttachment> = const { Cell::new(WorkerAttachment::OutsideRuntime) };
}

pub(crate) fn enter_runtime_worker() {
    WORKER_ATTACHMENT.with(|state| state.set(WorkerAttachment::Unattached));
}

pub(crate) fn exit_runtime_worker() {
    if let WorkerAttachment::Attached(vm) =
        WORKER_ATTACHMENT.with(|state| state.replace(WorkerAttachment::OutsideRuntime))
    {
        // SAFETY: This is the same worker that attached to the live VM.
        let _ = unsafe { detach_current_thread(vm as JavaVm) };
    }
}

fn retain_worker_attachment(vm: JavaVm) -> bool {
    WORKER_ATTACHMENT.with(|state| {
        if matches!(state.get(), WorkerAttachment::Unattached) {
            state.set(WorkerAttachment::Attached(vm as usize));
            true
        } else {
            false
        }
    })
}

#[repr(C)]
union JValue {
    z: JBoolean,
    b: i8,
    c: u16,
    s: i16,
    i: JInt,
    j: JLong,
    f: f32,
    d: f64,
    l: JObject,
}

/// Owns the Java controller global reference.
///
/// All stored values are opaque JNI handles represented as integers, so the
/// object can be shared with the runtime's outbound dialing tasks. Calls attach
/// the current Rust thread before touching the Java object.
struct JniSocketProtector {
    vm: usize,
    controller: usize,
    protect_method: usize,
    owner_uid_method: Option<usize>,
    network: RwLock<Option<BoundNetwork>>,
}

struct BoundNetwork {
    registration_id: JLong,
    handle: u64,
    revoked: CancellationToken,
}

impl BoundNetwork {
    fn new(network_handle: JLong) -> Result<Self, ()> {
        if network_handle == 0 {
            return Err(());
        }
        let registration_id = NEXT_BOUND_REGISTRATION
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| ())?;
        Ok(Self {
            registration_id,
            // Android NDK net_handle_t is the u64 bit pattern of the Java long.
            handle: network_handle as u64,
            revoked: CancellationToken::new(),
        })
    }
}

impl SocketProtector for JniSocketProtector {
    fn bound_android_network(&self) -> Option<(i64, u64, CancellationToken)> {
        let guard = self
            .network
            .read()
            .unwrap_or_else(|error| error.into_inner());
        guard.as_ref().map(|network| {
            (
                network.registration_id,
                network.handle,
                network.revoked.clone(),
            )
        })
    }

    fn invalidate_bound_android_network(&self, registration_id: JLong) -> bool {
        let guard = self
            .network
            .read()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(network) = guard.as_ref()
            && network.registration_id == registration_id
        {
            network.revoked.cancel();
            true
        } else {
            false
        }
    }

    fn update_bound_android_network(
        &self,
        registration_id: JLong,
        new_network_handle: u64,
    ) -> Option<JLong> {
        if new_network_handle == 0 {
            return None;
        }
        let mut guard = self
            .network
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let current = guard.as_ref()?;
        if current.registration_id != registration_id {
            return None;
        }
        let replacement = BoundNetwork::new(new_network_handle as JLong).ok()?;
        let next_id = replacement.registration_id;
        if let Some(previous) = guard.replace(replacement) {
            previous.revoked.cancel();
        }
        Some(next_id)
    }

    fn protect(&self, socket_fd: i32) -> io::Result<()> {
        let vm = self.vm as JavaVm;
        let Some((env, attached)) = (unsafe { current_env(vm) }) else {
            return Err(protect_error(
                "unable to attach the outbound thread to the JVM",
            ));
        };

        let argument = JValue { i: socket_fd };
        let accepted = unsafe {
            call_boolean_method(
                env,
                self.controller as JObject,
                self.protect_method as JMethodId,
                &raw const argument,
            )
        };
        // An exception must never be mistaken for a successful protect call,
        // even if a broken Java implementation returned true before throwing.
        let had_exception = unsafe { clear_pending_exception(env) };
        // Only native workers with an explicit exit hook retain an attachment.
        // Java-owned and other calling threads keep their existing ownership.
        if attached && !retain_worker_attachment(vm) {
            let _ = unsafe { detach_current_thread(vm) };
        }

        if accepted == JNI_TRUE && !had_exception {
            Ok(())
        } else if had_exception {
            Err(protect_error(
                "Android protect controller threw an exception",
            ))
        } else {
            Err(protect_error(
                "Android protect controller rejected the socket",
            ))
        }
    }

    fn connection_owner_uid(
        &self,
        network: crate::config::Network,
        source: std::net::SocketAddr,
        destination: std::net::SocketAddr,
    ) -> ConnectionOwnerUid {
        let Some(method) = self.owner_uid_method else {
            return ConnectionOwnerUid::Unavailable;
        };
        let vm = self.vm as JavaVm;
        let Some((env, attached)) = (unsafe { current_env(vm) }) else {
            return ConnectionOwnerUid::Unknown;
        };

        let protocol: JInt = match network {
            crate::config::Network::Tcp => libc::IPPROTO_TCP,
            crate::config::Network::Udp => libc::IPPROTO_UDP,
        };
        let src_bytes: &[u8] = match source.ip() {
            std::net::IpAddr::V4(ip) => &ip.octets()[..],
            std::net::IpAddr::V6(ip) => &ip.octets()[..],
        };
        let dst_bytes: &[u8] = match destination.ip() {
            std::net::IpAddr::V4(ip) => &ip.octets()[..],
            std::net::IpAddr::V6(ip) => &ip.octets()[..],
        };

        let src_array = unsafe { new_byte_array(env, src_bytes) };
        let dst_array = if src_array.is_some() {
            unsafe { new_byte_array(env, dst_bytes) }
        } else {
            None
        };
        let uid = if let (Some(src_array), Some(dst_array)) = (src_array, dst_array) {
            let arguments = [
                JValue { i: protocol },
                JValue { l: src_array },
                JValue {
                    i: JInt::from(source.port()),
                },
                JValue { l: dst_array },
                JValue {
                    i: JInt::from(destination.port()),
                },
            ];
            unsafe {
                call_int_method(
                    env,
                    self.controller as JObject,
                    method as JMethodId,
                    arguments.as_ptr(),
                )
            }
        } else {
            -1
        };
        let had_exception = unsafe { clear_pending_exception(env) };
        if let Some(array) = dst_array {
            unsafe { delete_local_ref(env, array) };
        }
        if let Some(array) = src_array {
            unsafe { delete_local_ref(env, array) };
        }
        if attached && !retain_worker_attachment(vm) {
            let _ = unsafe { detach_current_thread(vm) };
        }

        if !had_exception && uid >= 0 {
            ConnectionOwnerUid::Resolved(uid as u32)
        } else {
            ConnectionOwnerUid::Unknown
        }
    }
}

impl Drop for JniSocketProtector {
    fn drop(&mut self) {
        let vm = self.vm as JavaVm;
        let Some((env, attached)) = (unsafe { current_env(vm) }) else {
            // A global reference cannot safely be touched without a live
            // JNIEnv. This can only happen during JVM teardown; leaking the
            // reference is safer than dereferencing an invalid VM table.
            return;
        };
        unsafe { delete_global_ref(env, self.controller as JObject) };
        if attached {
            let _ = unsafe { detach_current_thread(vm) };
        }
    }
}

fn protect_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn JNI_OnLoad(vm: JavaVm, _reserved: *mut c_void) -> JInt {
    if vm.is_null() {
        return JNI_ERR;
    }
    match JAVA_VM.set(vm as usize) {
        Ok(()) => JNI_VERSION_1_6,
        Err(_) if JAVA_VM.get().copied() == Some(vm as usize) => JNI_VERSION_1_6,
        Err(_) => JNI_ERR,
    }
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn JNI_OnUnload(_vm: JavaVm, _reserved: *mut c_void) {
    // Normal hosts stop the TUN instance before unloading the library. The
    // registry rejects controller removal while a TUN lease is held, so no
    // TUN runtime can observe a freed Java global reference.
    let _ = std::panic::catch_unwind(|| replace_android_socket_protector(None));
}

/// Invokes the runtime registry using unmodified UTF-8 bytes.
///
/// A byte array is deliberate: JNI strings use Modified UTF-8 and therefore
/// are not a safe transport for arbitrary JSON containing non-ASCII text or
/// supplementary Unicode characters such as emoji.
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn Java_io_github_yuandevteam_vole_NativeVole_nativeInvoke(
    env: JniEnv,
    _receiver: JObject,
    request: JByteArray,
) -> JByteArray {
    crate::logging::install_panic_hook();
    if is_runtime_thread() {
        return unsafe { new_byte_array(env, &runtime_thread_response()) }
            .unwrap_or(ptr::null_mut());
    }
    // A null or unreadable array is dispatched as an empty request so callers
    // still receive the standard failure envelope whenever JNI can allocate
    // the response array.
    let request = unsafe { copy_byte_array(env, request) }.unwrap_or_default();
    let response = match std::panic::catch_unwind(|| invoke_owned_bytes(request)) {
        Ok(response) => response,
        Err(payload) => {
            let detail = crate::logging::describe_panic(payload.as_ref());
            tracing::error!(
                target: "vole::panic",
                boundary = "android_jni",
                detail = %detail,
                "panic caught at the Android JNI boundary"
            );
            crate::invoke::serialize_response(crate::invoke::InvokeResponse::failure(format!(
                "panic caught at the Android JNI boundary: {detail}"
            )))
        }
    };
    let response = zeroize::Zeroizing::new(response);
    unsafe { new_byte_array(env, &response) }.unwrap_or(ptr::null_mut())
}

/// Registers a runtime-local controller with method `boolean protect(int fd)`.
///
/// `io.github.yuandevteam.vole` is Vole's stable Android namespace. The dispatcher
/// accepts replacement whenever no instance currently holds the Android TUN lease.
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn Java_io_github_yuandevteam_vole_NativeVole_nativeRegisterProtectController(
    env: JniEnv,
    _receiver: JObject,
    controller: JObject,
) -> JBoolean {
    if is_runtime_thread() {
        return JNI_FALSE;
    }
    let result = std::panic::catch_unwind(|| unsafe { register_controller(env, controller, None) });
    match result {
        Ok(Ok(())) => JNI_TRUE,
        Ok(Err(())) | Err(_) => JNI_FALSE,
    }
}

/// Registers the controller and immutable physical Network for one TUN lease.
/// Zero indicates failure; the nonzero identifier is required for revocation.
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn Java_io_github_yuandevteam_vole_NativeVole_nativeRegisterBoundProtectController(
    env: JniEnv,
    _receiver: JObject,
    controller: JObject,
    network_handle: JLong,
) -> JLong {
    if is_runtime_thread() {
        return 0;
    }
    let result = std::panic::catch_unwind(|| {
        let network = BoundNetwork::new(network_handle)?;
        let id = network.registration_id;
        unsafe { register_controller(env, controller, Some(network)) }?;
        Ok::<_, ()>(id)
    });
    result.ok().and_then(Result::ok).unwrap_or(0)
}

/// Revokes only the matching registration. The host still runs normal Stop.
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn Java_io_github_yuandevteam_vole_NativeVole_nativeInvalidateBoundProtectController(
    _env: JniEnv,
    _receiver: JObject,
    registration_id: JLong,
) -> JBoolean {
    if registration_id <= 0 || is_runtime_thread() {
        return JNI_FALSE;
    }
    let result =
        std::panic::catch_unwind(|| invalidate_bound_android_socket_protector(registration_id));
    match result {
        Ok(true) => JNI_TRUE,
        Ok(false) | Err(_) => JNI_FALSE,
    }
}

/// Rotates the active bound physical Network in place while a TUN lease is running.
///
/// Cancels the prior network's revocation token (draining stale sockets on the
/// previous interface) and issues a new non-zero registration identifier for
/// subsequent outbound connections and DNS sockets. Zero indicates rejection.
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn Java_io_github_yuandevteam_vole_NativeVole_nativeUpdateBoundNetwork(
    _env: JniEnv,
    _receiver: JObject,
    registration_id: JLong,
    new_network_handle: JLong,
) -> JLong {
    if registration_id <= 0 || new_network_handle == 0 || is_runtime_thread() {
        return 0;
    }
    let result = std::panic::catch_unwind(|| {
        update_bound_android_socket_protector(registration_id, new_network_handle as u64)
    });
    result.ok().flatten().unwrap_or(0)
}

/// Unregisters the Android controller while no TUN lease is held.
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn Java_io_github_yuandevteam_vole_NativeVole_nativeUnregisterProtectController(
    _env: JniEnv,
    _receiver: JObject,
) -> JBoolean {
    if is_runtime_thread() {
        return JNI_FALSE;
    }
    let result = std::panic::catch_unwind(|| replace_android_socket_protector(None));
    match result {
        Ok(Ok(())) => JNI_TRUE,
        Ok(Err(_)) | Err(_) => JNI_FALSE,
    }
}

unsafe fn register_controller(
    env: JniEnv,
    controller: JObject,
    network: Option<BoundNetwork>,
) -> Result<(), ()> {
    if env.is_null() || controller.is_null() {
        return Err(());
    }
    let Some(vm) = JAVA_VM.get().copied() else {
        return Err(());
    };
    let Some(protect_method) = (unsafe { find_protect_method(env, controller) }) else {
        let _ = unsafe { clear_pending_exception(env) };
        return Err(());
    };
    if unsafe { clear_pending_exception(env) } {
        return Err(());
    }
    let owner_uid_method = unsafe { find_owner_uid_method(env, controller) };
    if unsafe { clear_pending_exception(env) } {
        return Err(());
    }
    let owner_uid_method = owner_uid_method?.map(|m| m as usize);
    let Some(global_controller) = (unsafe { new_global_ref(env, controller) }) else {
        let _ = unsafe { clear_pending_exception(env) };
        return Err(());
    };
    if unsafe { clear_pending_exception(env) } {
        unsafe { delete_global_ref(env, global_controller) };
        return Err(());
    }

    let protector = Arc::new(JniSocketProtector {
        vm,
        controller: global_controller as usize,
        protect_method: protect_method as usize,
        owner_uid_method,
        network: RwLock::new(network),
    });
    replace_android_socket_protector(Some(protector)).map_err(|_| ())
}

unsafe fn find_protect_method(env: JniEnv, controller: JObject) -> Option<JMethodId> {
    let class = unsafe { get_object_class(env, controller) }?;
    let name = c"protect";
    let signature = c"(I)Z";
    let method = unsafe { get_method_id(env, class, name.as_ptr(), signature.as_ptr()) };
    unsafe { delete_local_ref(env, class) };
    method
}

unsafe fn find_owner_uid_method(env: JniEnv, controller: JObject) -> Result<Option<JMethodId>, ()> {
    let class = unsafe { get_object_class(env, controller) }.ok_or(())?;
    let name = c"resolveConnectionOwnerUid";
    let signature = c"(I[BI[BI)I";
    let method = unsafe { get_method_id(env, class, name.as_ptr(), signature.as_ptr()) };
    unsafe { delete_local_ref(env, class) };
    if method.is_some() {
        return Ok(method);
    }
    // Only a genuinely absent method permits a legacy protector. In
    // particular an allocation failure must not silently disable the guard.
    let exception = unsafe { take_pending_exception(env) }?.ok_or(())?;
    let missing = unsafe { is_missing_method(env, exception) };
    unsafe { delete_local_ref(env, exception) };
    if missing { Ok(None) } else { Err(()) }
}

unsafe fn is_missing_method(env: JniEnv, exception: JObject) -> bool {
    let (Some(find), Some(check)) = (unsafe { env_function(env, JNI_FIND_CLASS) }, unsafe {
        env_function(env, JNI_IS_INSTANCE_OF)
    }) else {
        return false;
    };
    // SAFETY: FindClass and IsInstanceOf have these JNINativeInterface signatures.
    let find: unsafe extern "system" fn(JniEnv, *const c_char) -> JObject =
        unsafe { transmute(find) };
    let check: unsafe extern "system" fn(JniEnv, JObject, JObject) -> JBoolean =
        unsafe { transmute(check) };
    let class = unsafe { find(env, c"java/lang/NoSuchMethodError".as_ptr()) };
    if class.is_null() {
        return false;
    }
    let missing = unsafe { check(env, exception, class) } == JNI_TRUE;
    unsafe { delete_local_ref(env, class) };
    missing
}

unsafe fn current_env(vm: JavaVm) -> Option<(JniEnv, bool)> {
    if vm.is_null() {
        return None;
    }
    let get_env_pointer = unsafe { vm_function(vm, JVM_GET_ENV) }?;
    // SAFETY: function-table slot is specified by JNIInvokeInterface.
    let get_env: unsafe extern "system" fn(JavaVm, *mut JniEnv, JInt) -> JInt =
        unsafe { transmute(get_env_pointer) };
    let mut env = ptr::null_mut();
    let result = unsafe { get_env(vm, &mut env, JNI_VERSION_1_6) };
    if result == JNI_OK && !env.is_null() {
        return Some((env, false));
    }
    if result != JNI_EDETACHED {
        return None;
    }
    let attach_pointer = unsafe { vm_function(vm, JVM_ATTACH_CURRENT_THREAD) }?;
    // SAFETY: function-table slot is specified by JNIInvokeInterface.
    let attach: unsafe extern "system" fn(JavaVm, *mut JniEnv, *mut c_void) -> JInt =
        unsafe { transmute(attach_pointer) };
    if unsafe { attach(vm, &mut env, ptr::null_mut()) } == JNI_OK && !env.is_null() {
        Some((env, true))
    } else {
        None
    }
}

unsafe fn detach_current_thread(vm: JavaVm) -> JInt {
    let Some(pointer) = (unsafe { vm_function(vm, JVM_DETACH_CURRENT_THREAD) }) else {
        return JNI_ERR;
    };
    // SAFETY: function-table slot is specified by JNIInvokeInterface.
    let detach: unsafe extern "system" fn(JavaVm) -> JInt = unsafe { transmute(pointer) };
    unsafe { detach(vm) }
}

unsafe fn copy_byte_array(env: JniEnv, array: JByteArray) -> Option<Vec<u8>> {
    unsafe { copy_byte_array_bounded(env, array, MAX_INVOKE_BYTES) }
}

unsafe fn copy_byte_array_bounded(env: JniEnv, array: JByteArray, limit: usize) -> Option<Vec<u8>> {
    if env.is_null() || array.is_null() {
        return None;
    }
    let length_pointer = unsafe { env_function(env, JNI_GET_ARRAY_LENGTH) }?;
    // SAFETY: function-table slot is specified by JNINativeInterface.
    let get_length: unsafe extern "system" fn(JniEnv, JByteArray) -> JSize =
        unsafe { transmute(length_pointer) };
    let length = usize::try_from(unsafe { get_length(env, array) }).ok()?;
    // Enforce the caller's bound before allocating or copying Java input.
    if length > limit || unsafe { clear_pending_exception(env) } {
        return None;
    }
    let mut output = Vec::new();
    output.try_reserve_exact(length).ok()?;
    output.resize(length, 0);
    if length != 0 {
        let region_pointer = unsafe { env_function(env, JNI_GET_BYTE_ARRAY_REGION) }?;
        // SAFETY: function-table slot is specified by JNINativeInterface.
        let get_region: unsafe extern "system" fn(JniEnv, JByteArray, JSize, JSize, *mut i8) =
            unsafe { transmute(region_pointer) };
        let jni_length = JSize::try_from(length).ok()?;
        unsafe { get_region(env, array, 0, jni_length, output.as_mut_ptr().cast()) };
    }
    (!unsafe { clear_pending_exception(env) }).then_some(output)
}

unsafe fn new_byte_array(env: JniEnv, value: &[u8]) -> Option<JByteArray> {
    if env.is_null() {
        return None;
    }
    let length = JSize::try_from(value.len()).ok()?;
    let new_array_pointer = unsafe { env_function(env, JNI_NEW_BYTE_ARRAY) }?;
    // SAFETY: function-table slot is specified by JNINativeInterface.
    let new_array: unsafe extern "system" fn(JniEnv, JSize) -> JByteArray =
        unsafe { transmute(new_array_pointer) };
    let array = unsafe { new_array(env, length) };
    if array.is_null() || unsafe { clear_pending_exception(env) } {
        return None;
    }
    if length != 0 {
        let set_region_pointer = unsafe { env_function(env, JNI_SET_BYTE_ARRAY_REGION) }?;
        // SAFETY: function-table slot is specified by JNINativeInterface.
        let set_region: unsafe extern "system" fn(JniEnv, JByteArray, JSize, JSize, *const i8) =
            unsafe { transmute(set_region_pointer) };
        unsafe { set_region(env, array, 0, length, value.as_ptr().cast()) };
        if unsafe { clear_pending_exception(env) } {
            unsafe { delete_local_ref(env, array) };
            return None;
        }
    }
    Some(array)
}

unsafe fn new_global_ref(env: JniEnv, object: JObject) -> Option<JObject> {
    let pointer = unsafe { env_function(env, JNI_NEW_GLOBAL_REF) }?;
    // SAFETY: function-table slot is specified by JNINativeInterface.
    let function: unsafe extern "system" fn(JniEnv, JObject) -> JObject =
        unsafe { transmute(pointer) };
    let reference = unsafe { function(env, object) };
    (!reference.is_null()).then_some(reference)
}

unsafe fn delete_global_ref(env: JniEnv, object: JObject) {
    if object.is_null() {
        return;
    }
    if let Some(pointer) = unsafe { env_function(env, JNI_DELETE_GLOBAL_REF) } {
        // SAFETY: function-table slot is specified by JNINativeInterface.
        let function: unsafe extern "system" fn(JniEnv, JObject) = unsafe { transmute(pointer) };
        unsafe { function(env, object) };
    }
}

unsafe fn delete_local_ref(env: JniEnv, object: JObject) {
    if object.is_null() {
        return;
    }
    if let Some(pointer) = unsafe { env_function(env, JNI_DELETE_LOCAL_REF) } {
        // SAFETY: function-table slot is specified by JNINativeInterface.
        let function: unsafe extern "system" fn(JniEnv, JObject) = unsafe { transmute(pointer) };
        unsafe { function(env, object) };
    }
}

unsafe fn get_object_class(env: JniEnv, object: JObject) -> Option<JObject> {
    let pointer = unsafe { env_function(env, JNI_GET_OBJECT_CLASS) }?;
    // SAFETY: function-table slot is specified by JNINativeInterface.
    let function: unsafe extern "system" fn(JniEnv, JObject) -> JObject =
        unsafe { transmute(pointer) };
    let class = unsafe { function(env, object) };
    (!class.is_null()).then_some(class)
}

unsafe fn get_method_id(
    env: JniEnv,
    class: JObject,
    name: *const c_char,
    signature: *const c_char,
) -> Option<JMethodId> {
    let pointer = unsafe { env_function(env, JNI_GET_METHOD_ID) }?;
    // SAFETY: function-table slot is specified by JNINativeInterface.
    let function: unsafe extern "system" fn(
        JniEnv,
        JObject,
        *const c_char,
        *const c_char,
    ) -> JMethodId = unsafe { transmute(pointer) };
    let method = unsafe { function(env, class, name, signature) };
    (!method.is_null()).then_some(method)
}

unsafe fn call_boolean_method(
    env: JniEnv,
    object: JObject,
    method: JMethodId,
    arguments: *const JValue,
) -> JBoolean {
    let Some(pointer) = (unsafe { env_function(env, JNI_CALL_BOOLEAN_METHOD_A) }) else {
        return JNI_FALSE;
    };
    // SAFETY: function-table slot is specified by JNINativeInterface.
    let function: unsafe extern "system" fn(JniEnv, JObject, JMethodId, *const JValue) -> JBoolean =
        unsafe { transmute(pointer) };
    unsafe { function(env, object, method, arguments) }
}

unsafe fn call_int_method(
    env: JniEnv,
    object: JObject,
    method: JMethodId,
    arguments: *const JValue,
) -> JInt {
    let Some(pointer) = (unsafe { env_function(env, JNI_CALL_INT_METHOD_A) }) else {
        return -1;
    };
    // SAFETY: function-table slot is specified by JNINativeInterface.
    let function: unsafe extern "system" fn(JniEnv, JObject, JMethodId, *const JValue) -> JInt =
        unsafe { transmute(pointer) };
    unsafe { function(env, object, method, arguments) }
}

/// Returns true for an exception or for an unusable exception API.
unsafe fn clear_pending_exception(env: JniEnv) -> bool {
    match unsafe { take_pending_exception(env) } {
        Ok(None) => false,
        Ok(Some(exception)) => {
            unsafe { delete_local_ref(env, exception) };
            true
        }
        Err(()) => true,
    }
}

unsafe fn take_pending_exception(env: JniEnv) -> Result<Option<JObject>, ()> {
    let occurred_pointer = unsafe { env_function(env, JNI_EXCEPTION_OCCURRED) }.ok_or(())?;
    // SAFETY: function-table slot is specified by JNINativeInterface.
    let occurred: unsafe extern "system" fn(JniEnv) -> JObject =
        unsafe { transmute(occurred_pointer) };
    let exception = unsafe { occurred(env) };
    if exception.is_null() {
        return Ok(None);
    }
    let clear_pointer = unsafe { env_function(env, JNI_EXCEPTION_CLEAR) }.ok_or(())?;
    // SAFETY: function-table slot is specified by JNINativeInterface.
    let clear: unsafe extern "system" fn(JniEnv) = unsafe { transmute(clear_pointer) };
    unsafe { clear(env) };
    Ok(Some(exception))
}

unsafe fn env_function(env: JniEnv, index: usize) -> Option<*const c_void> {
    if env.is_null() {
        return None;
    }
    // `_JNIEnv` contains the JNINativeInterface pointer as its first field.
    let table = unsafe { *env.cast::<*const *const c_void>() };
    if table.is_null() {
        return None;
    }
    let function = unsafe { *table.add(index) };
    (!function.is_null()).then_some(function)
}

unsafe fn vm_function(vm: JavaVm, index: usize) -> Option<*const c_void> {
    if vm.is_null() {
        return None;
    }
    // `_JavaVM` contains the JNIInvokeInterface pointer as its first field.
    let table = unsafe { *vm.cast::<*const *const c_void>() };
    if table.is_null() {
        return None;
    }
    let function = unsafe { *table.add(index) };
    (!function.is_null()).then_some(function)
}
