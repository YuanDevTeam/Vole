//! Linux plain socket setup under the existing initialization owner. No callback
//! or arbitrary initialization closure is executed by this admission path.
use super::*;

impl Dialer {
    pub(super) fn permits_plain_native_socket_setup(&self) -> bool {
        if self.tfo
            || self.mptcp
            || self.protector.is_some()
            || self.source_binding.is_some()
            || self.egress.interface.is_some()
            || self.dns_binding.is_some()
        {
            return false;
        }
        #[cfg(feature = "tun")]
        if self
            .linux_policy
            .as_ref()
            .is_some_and(|policy| policy.detects_interface())
        {
            return false;
        }
        true
    }

    pub(super) async fn prepare_plain_native_tcp_socket(
        &self,
        address: SocketAddr,
    ) -> io::Result<(TcpSocket, crate::resources::observation::Guard, SocketAddr)> {
        let address = self.connected_address(address)?;
        self.validate_egress()?;
        let source_address = self.source_address_for(address)?;
        let admission = self.initialization.admit().await?;
        admission.check()?;
        let socket = new_plain_tcp_socket(address.is_ipv6())?;
        let (socket, guard) =
            self.configure_tcp_socket(socket, address, source_address, &|| admission.check())?;
        admission.check()?;
        Ok((socket, guard, address))
    }

    pub(super) async fn bind_plain_native_udp_socket(
        &self,
        destination: SocketAddr,
        bind_address: SocketAddr,
        options: UdpSocketOptions,
    ) -> io::Result<PhysicalDatagram> {
        let admission = self.initialization.admit().await?;
        admission.check()?;
        let (socket, guard) =
            self.configure_udp_socket(destination, bind_address, options, &|| admission.check())?;
        let socket = UdpSocket::from_std(socket)?;
        admission.check()?;
        Ok(ObservedIo::with_guard(socket, guard))
    }
}
