//! Opt-in signed test package only. No profile / Invoke option enables these
//! experiments and production builds never include this module.
use std::{io, num::NonZeroU16, time::Duration};

use windows::{
    Networking::{HostName, Sockets::DatagramSocket, Vpn::VpnChannel},
    Win32::Foundation::E_FAIL,
    core::{Error, GUID, HSTRING, IInspectable, Result},
};

use crate::dialer::PhysicalDatagram;

pub(super) fn replace_enabled() -> bool {
    option_env!("VOLE_UWP_VERIFY_REPLACEMENT") == Some("1")
}

pub(super) fn replace(
    channel: &VpnChannel,
    host: &HostName,
    back_port: NonZeroU16,
) -> Result<(DatagramSocket, NonZeroU16)> {
    let socket = DatagramSocket::new()?;
    // Windows requires a new, unconnected socket at the association point.
    channel.ReplaceAndAssociateTransport(&socket, None::<&IInspectable>)?;
    socket.BindEndpointAsync(host, &HSTRING::new())?.join()?;
    let port = socket
        .Information()?
        .LocalPort()?
        .to_string_lossy()
        .parse::<NonZeroU16>()
        .map_err(|_| Error::new(E_FAIL, "invalid Windows VPN replacement port"))?;
    socket
        .ConnectAsync(host, &back_port.to_string().into())?
        .join()?;
    Ok((socket, port))
}

const CHALLENGE: u8 = 0x57;

pub(super) fn is_challenge(bytes: &[u8]) -> bool {
    bytes.len() == 17 && bytes[0] == CHALLENGE
}

pub(super) async fn verify_wake(socket: &PhysicalDatagram, port: NonZeroU16) -> io::Result<()> {
    let before = socket.local_addr()?;
    let mut peer = socket.peer_addr()?;
    if peer.ip() != before.ip() || peer.port() == port.get() || port.get() == before.port() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    peer.set_port(port.get());
    socket.connect(peer).await?;
    if socket.local_addr()? != before || socket.peer_addr()? != peer {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    let mut challenge = [CHALLENGE; 17];
    challenge[1..].copy_from_slice(
        &GUID::new()
            .map_err(io::Error::other)?
            .to_u128()
            .to_le_bytes(),
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        if socket.send(&challenge).await? != challenge.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let mut reply = [0; 18];
        loop {
            let count = socket.recv(&mut reply).await?;
            if reply[..count] == challenge {
                return Ok(());
            }
        }
    })
    .await?
}
