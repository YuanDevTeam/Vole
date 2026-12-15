//! Windows socket binding without changing the Provider's immutable session.
use super::*;
use windows::{
    Win32::{
        Foundation::NO_ERROR,
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceAliasToLuid, ConvertInterfaceGuidToLuid,
                ConvertInterfaceLuidToIndex, ConvertInterfaceNameToLuidW,
            },
            Ndis::NET_LUID_LH,
        },
    },
    core::{GUID, PCWSTR},
};

pub(crate) fn interface_index(name: &str) -> io::Result<NonZeroU32> {
    let mut luid = NET_LUID_LH::default();
    let status = if let Ok(guid) = GUID::try_from(name.trim_matches(['{', '}'])) {
        // SAFETY: both SDK values remain live for the synchronous conversion.
        unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) }
    } else {
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: the interface string is NUL terminated and the output is live.
        let alias = unsafe { ConvertInterfaceAliasToLuid(PCWSTR(wide.as_ptr()), &mut luid) };
        if alias == NO_ERROR {
            alias
        } else {
            // Also accept the canonical system interface name.
            unsafe { ConvertInterfaceNameToLuidW(PCWSTR(wide.as_ptr()), &mut luid) }
        }
    };
    if status != NO_ERROR {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "outbound interface is unavailable",
        ));
    }
    let mut index = 0;
    // SAFETY: luid was initialized by a successful conversion above.
    if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } != NO_ERROR {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "outbound interface is unavailable",
        ));
    }
    NonZeroU32::new(index).ok_or_else(|| io::ErrorKind::NotFound.into())
}

impl Dialer {
    pub(super) fn apply_configured_interface(
        &self,
        socket: RawSocket,
        destination: SocketAddr,
    ) -> io::Result<()> {
        if destination.ip().is_loopback() {
            return Ok(());
        }
        if let Some(path) = &self.bound_path {
            path.check()?;
            crate::windows_network::check_route(path.route(), destination.ip())?;
        }
        let Some(name) = &self.egress.interface else {
            return Ok(());
        };
        #[cfg(feature = "windows-uwp")]
        if self.dns_binding.is_some() {
            // for_dns_source already validated the authoritative Provider
            // adapter; its explicit source binding wins over global defaults.
            return Ok(());
        }
        let index = interface_index(name)?;
        #[cfg(feature = "windows-uwp")]
        if let Some(binding) = self.interface_binding {
            if let Some(adapter) = &self.physical_adapter {
                if interface_index(adapter)? != index {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "interface-name conflicts with the physical network binding",
                    ));
                }
                return Ok(());
            }
            let bound = if destination.is_ipv6() {
                binding.ipv6.map(|(_, index)| index)
            } else {
                binding.ipv4.map(|(_, index)| index)
            };
            if bound != Some(index) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "interface-name conflicts with the physical network binding",
                ));
            }
            // apply_interface_binding already set the Provider's source/index.
            return Ok(());
        }
        let ipv6 = destination.is_ipv6();
        let (level, option) = if ipv6 {
            (IPPROTO_IPV6.0, IPV6_UNICAST_IF)
        } else {
            (IPPROTO_IP.0, IP_UNICAST_IF)
        };
        let value = interface_option_value(index, ipv6);
        let socket = usize::try_from(socket).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: the owned socket is live and the required DWORD is four bytes.
        if unsafe { setsockopt(SOCKET(socket), level, option, Some(&value)) } == SOCKET_ERROR {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0));
        }
        Ok(())
    }
}

pub(crate) mod udp_batch {
    use super::PhysicalDatagram;
    use socket2::{MsgHdr, SockAddr, SockRef};
    use std::{
        io::{self, IoSlice},
        mem::{align_of, offset_of, size_of},
        net::SocketAddr,
    };
    use windows::Win32::Networking::WinSock::{
        CMSGHDR, IPPROTO_UDP, UDP_SEND_MSG_SIZE, WSAENOPROTOOPT, WSAEOPNOTSUPP,
    };

    // The SDK's WSA_CMSG_LEN and WSA_CMSG_SPACE differ by trailing alignment.
    const DATA_OFFSET: usize = size_of::<CMSGHDR>().next_multiple_of(align_of::<usize>());
    const CONTROL_LEN: usize = DATA_OFFSET + size_of::<u32>();
    const CONTROL_SPACE: usize = (size_of::<CMSGHDR>()
        + size_of::<u32>().next_multiple_of(align_of::<CMSGHDR>()))
    .next_multiple_of(align_of::<usize>());

    #[repr(C)]
    struct SegmentControl {
        _align: [CMSGHDR; 0],
        bytes: [u8; CONTROL_SPACE],
    }

    impl SegmentControl {
        fn new(segment_len: u32) -> Self {
            let mut bytes = [0; CONTROL_SPACE];
            let len = offset_of!(CMSGHDR, cmsg_len);
            let level = offset_of!(CMSGHDR, cmsg_level);
            let kind = offset_of!(CMSGHDR, cmsg_type);
            bytes[len..len + size_of::<usize>()].copy_from_slice(&CONTROL_LEN.to_ne_bytes());
            bytes[level..level + size_of::<i32>()].copy_from_slice(&IPPROTO_UDP.0.to_ne_bytes());
            bytes[kind..kind + size_of::<i32>()].copy_from_slice(&UDP_SEND_MSG_SIZE.to_ne_bytes());
            bytes[DATA_OFFSET..CONTROL_LEN].copy_from_slice(&segment_len.to_ne_bytes());
            Self { _align: [], bytes }
        }
    }

    pub(crate) fn is_udp_segmentation_unavailable(error: &io::Error) -> bool {
        error.raw_os_error() == Some(WSAENOPROTOOPT.0)
            || error.raw_os_error() == Some(WSAEOPNOTSUPP.0)
    }

    #[cfg(test)]
    pub(crate) fn unsupported_udp_segmentation_errors() -> [io::Error; 2] {
        [
            io::Error::from_raw_os_error(WSAENOPROTOOPT.0),
            io::Error::from_raw_os_error(WSAEOPNOTSUPP.0),
        ]
    }

    pub(crate) fn send_segmented_datagrams(
        socket: &PhysicalDatagram,
        peer: SocketAddr,
        buffers: &[IoSlice<'_>],
        segment_len: u32,
    ) -> io::Result<usize> {
        let address = SockAddr::from(peer);
        let control = SegmentControl::new(segment_len);
        let message = MsgHdr::new()
            .with_addr(&address)
            .with_buffers(buffers)
            .with_control(&control.bytes);
        // No socket option is persisted. Only this message has a segment size.
        SockRef::from(&**socket).sendmsg(&message, 0)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn segment_control_uses_the_windows_send_message_layout() {
            let control = SegmentControl::new(1200);
            assert!((control.bytes.as_ptr() as usize).is_multiple_of(align_of::<CMSGHDR>()));
            let (header, value) = control.bytes.split_at(DATA_OFFSET);
            assert_eq!(
                usize::from_ne_bytes(header[..size_of::<usize>()].try_into().unwrap()),
                CONTROL_LEN
            );
            assert_eq!(&value[..size_of::<u32>()], &1200u32.to_ne_bytes());
            assert!(value[size_of::<u32>()..].iter().all(|&byte| byte == 0));
        }
    }
}
