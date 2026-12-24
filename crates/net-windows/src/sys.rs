// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The calls themselves. Every socket comes from a borrow of its owner, so it
//! is open for the call; every buffer and structure is a live one of this
//! module's or the caller's, passed with its own length.

#![allow(
    unsafe_code,
    reason = "a platform-FFI crate's calls (threat-model.md TM-7)"
)]

use std::ffi::c_void;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::os::windows::io::{AsRawSocket as _, AsSocket, BorrowedSocket};
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR, WIN32_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, GetBestRoute2, GetIfEntry2Ex, GetUnicastIpAddressEntry,
    IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, MIB_IF_ROW2, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    MibIfEntryNormalWithoutStatistics, NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::NetworkManagement::Ndis::{
    IfOperStatusUp, MediaConnectStateDisconnected, NET_IF_ACCESS_BROADCAST, NdisMedium802_3,
    NdisPhysicalMediumWiMax, NdisPhysicalMediumWirelessWan,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, CMSGHDR, IN_ADDR, IN_ADDR_0, IN_PKTINFO, IN6_ADDR, IN6_ADDR_0,
    IP_PKTINFO, IP_RECVTTL, IP_TTL, IPPROTO_IP, IpDadStateTentative, LPFN_WSARECVMSG, MSG_CTRUNC,
    MSG_TRUNC, SIO_GET_EXTENSION_FUNCTION_POINTER, SO_RANDOMIZE_PORT, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_INET, SOCKET, SOL_SOCKET, WSABUF, WSAECONNRESET, WSAEMSGSIZE, WSAENETRESET,
    WSAID_WSARECVMSG, WSAIoctl, WSAMSG, WSASendMsg, setsockopt,
};
use windows_sys::Win32::System::WindowsProgramming::{
    QueryInterruptTime, QueryUnbiasedInterruptTime,
};
use windows_sys::core::GUID;

use crate::control::{self, Message};
use crate::reading::{self, Adapter};

// What the plain modules know by number and by offset is what Windows declares.
const _: () = assert!(reading::ETHERNET == IF_TYPE_ETHERNET_CSMACD);
const _: () = assert!(reading::WIFI == IF_TYPE_IEEE80211);
const _: () = assert!(reading::FRAMES_802_3 == NdisMedium802_3);
const _: () = assert!(reading::MOBILE == NdisPhysicalMediumWirelessWan);
const _: () = assert!(reading::WIMAX == NdisPhysicalMediumWiMax);
const _: () = assert!(reading::BROADCAST == NET_IF_ACCESS_BROADCAST);
const _: () = assert!(reading::UP == IfOperStatusUp);
const _: () = assert!(reading::DISCONNECTED == MediaConnectStateDisconnected);
const _: () = assert!(reading::TENTATIVE == IpDadStateTentative);
const _: () = assert!(control::HEADER == size_of::<CMSGHDR>());
const _: () = assert!(size_of::<IN_PKTINFO>() == 8);

/// The result of a call that returns its error.
fn check(error: WIN32_ERROR) -> io::Result<()> {
    if error == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error.cast_signed()))
    }
}

/// The result of a Winsock call, 0 when it worked.
fn check_socket(result: i32) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The size of a `T`, all of them small, as the calls want it.
fn size<T>() -> io::Result<u32> {
    u32::try_from(size_of::<T>()).map_err(io::Error::other)
}

fn raw(socket: BorrowedSocket<'_>) -> io::Result<SOCKET> {
    SOCKET::try_from(socket.as_raw_socket()).map_err(io::Error::other)
}

const fn ipv4(address: Ipv4Addr, port: u16) -> SOCKADDR_IN {
    SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: port.to_be(),
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(address.octets()),
            },
        },
        sin_zero: [0; 8],
    }
}

fn to_native(address: IpAddr) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(address) => SOCKADDR_INET {
            Ipv4: ipv4(address, 0),
        },
        IpAddr::V6(address) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: address.octets(),
                    },
                },
                ..Default::default()
            },
        },
    }
}

fn from_native(address: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: every variant starts with the family, and all bytes of the union
    // were written, by `Default` first.
    let family = unsafe { address.si_family };
    match family {
        AF_INET => {
            // SAFETY: as above; an IPv4 address is any four bytes.
            let bytes = unsafe { address.Ipv4.sin_addr.S_un.S_addr };
            Some(Ipv4Addr::from(bytes.to_ne_bytes()).into())
        }
        AF_INET6 => {
            // SAFETY: as above; an IPv6 address is any sixteen bytes.
            let bytes = unsafe { address.Ipv6.sin6_addr.u.Byte };
            Some(Ipv6Addr::from(bytes).into())
        }
        _ => None,
    }
}

/// What the interface of index `interface` is now.
///
/// # Errors
/// The system's refusal; `NotFound` when there is no such interface.
pub fn adapter(interface: u32) -> io::Result<Adapter> {
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: interface,
        ..Default::default()
    };
    // SAFETY: `row` is a whole row, which the call reads and fills.
    check(unsafe { GetIfEntry2Ex(MibIfEntryNormalWithoutStatistics, &raw mut row) })?;
    Ok(Adapter {
        kind: row.Type,
        medium: row.MediaType,
        physical: row.PhysicalMediumType,
        access: row.AccessType,
        status: row.OperStatus,
        media: row.MediaConnectState,
    })
}

/// Whether `address` of `interface` is still being checked for a duplicate.
///
/// # Errors
/// The system's refusal; `NotFound` when the interface does not hold it.
pub fn is_tentative(interface: u32, address: IpAddr) -> io::Result<bool> {
    let mut row = MIB_UNICASTIPADDRESS_ROW {
        Address: to_native(address),
        InterfaceIndex: interface,
        ..Default::default()
    };
    // SAFETY: `row` is a whole row, which the call reads and fills.
    check(unsafe { GetUnicastIpAddressEntry(&raw mut row) })?;
    Ok(reading::is_tentative(row.DadState))
}

/// A change that [`watch`] tells of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// This interface came, went, connected, disconnected or was set up anew.
    Interface(u32),
    /// This address of this interface came, went or changed its state.
    Address(u32, IpAddr),
}

type Told = Box<dyn Fn(Change) + Send + Sync>;

/// The reports [`watch`] asked for; dropping it ends them, once a call under
/// way has returned.
pub struct Watch {
    _registrations: [Registration; 2],
}

impl fmt::Debug for Watch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Watch").finish_non_exhaustive()
    }
}

/// One registration with the system, which calls `told` until it ends.
struct Registration {
    handle: HANDLE,
    told: Arc<Told>,
}

// SAFETY: the handle is the system's name for the registration, good on every
// thread, and `told` may be shared and sent.
unsafe impl Send for Registration {}

impl Drop for Registration {
    fn drop(&mut self) {
        // SAFETY: the handle is of a registration that worked and is ended
        // only here. The call waits for the callbacks under way, so none runs
        // after it.
        let ended = check(unsafe { CancelMibChangeNotify2(self.handle) });
        if ended.is_err() {
            // The system may still call: what it calls must stay for ever.
            std::mem::forget(Arc::clone(&self.told));
        }
    }
}

/// Has `told` called at every change of an interface or an address from now
/// on, on a thread of the system's. It must return soon, and must not drop the
/// [`Watch`], which would wait for it for ever.
///
/// # Errors
/// The system's refusal.
pub fn watch(told: impl Fn(Change) + Send + Sync + 'static) -> io::Result<Watch> {
    let told: Arc<Told> = Arc::new(Box::new(told));
    let context: *const c_void = Arc::as_ptr(&told).cast();
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: `context` points to `told`, which the registration keeps until
    // no callback runs any more, and is what `interface_changed` takes.
    check(unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(interface_changed),
            context,
            0,
            &raw mut handle,
        )
    })?;
    let interfaces = Registration {
        handle,
        told: Arc::clone(&told),
    };
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: as above, for `address_changed`.
    check(unsafe {
        NotifyUnicastIpAddressChange(
            AF_UNSPEC,
            Some(address_changed),
            context,
            0,
            &raw mut handle,
        )
    })?;
    let addresses = Registration { handle, told };
    Ok(Watch {
        _registrations: [interfaces, addresses],
    })
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the system passes a row that lives as long as this call, or null.
    if let Some(row) = unsafe { row.as_ref() } {
        // SAFETY: `watch` registered this function with such a context.
        unsafe { tell(context, Change::Interface(row.InterfaceIndex)) };
    }
}

unsafe extern "system" fn address_changed(
    context: *const c_void,
    row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: the system passes a row that lives as long as this call, or null.
    if let Some(row) = unsafe { row.as_ref() }
        && let Some(address) = from_native(&row.Address)
    {
        // SAFETY: `watch` registered this function with such a context.
        unsafe { tell(context, Change::Address(row.InterfaceIndex, address)) };
    }
}

/// Passes `change` on.
///
/// # Safety
/// `context` is null or points to a live [`Told`].
unsafe fn tell(context: *const c_void, change: Change) {
    // SAFETY: the caller's promise.
    if let Some(told) = unsafe { context.cast::<Told>().as_ref() } {
        told(change);
    }
}

/// How long the device has slept since it started: the time since then less
/// the time it was awake. Modern Standby may count as awake, since the system
/// never leaves its working state then.
#[must_use]
pub fn asleep() -> Duration {
    let (mut awake, mut all) = (0, 0);
    // In this order, a pause between the two readings only adds.
    // SAFETY: the call writes one number to a live one.
    let read = unsafe { QueryUnbiasedInterruptTime(&raw mut awake) };
    if read == 0 {
        return Duration::ZERO;
    }
    // SAFETY: as above.
    unsafe { QueryInterruptTime(&raw mut all) };
    reading::asleep(awake, all)
}

/// Has the system report the interface, the destination and the TTL of every
/// datagram that `socket`, an IPv4 one, receives: before it is bound, so that
/// none comes without.
///
/// # Errors
/// The system's refusal.
pub fn describe(socket: BorrowedSocket<'_>) -> io::Result<()> {
    turn_on(socket, IPPROTO_IP, IP_PKTINFO)?;
    turn_on(socket, IPPROTO_IP, IP_RECVTTL)
}

/// Has the system bind `socket` to a random port when it chooses one, instead
/// of the next of a count, which would link the sockets of one device.
///
/// # Errors
/// The system's refusal, as for a socket already bound.
pub fn randomize_port(socket: BorrowedSocket<'_>) -> io::Result<()> {
    turn_on(socket, SOL_SOCKET, SO_RANDOMIZE_PORT)
}

fn turn_on(socket: BorrowedSocket<'_>, level: i32, option: i32) -> io::Result<()> {
    let on = 1_u32.to_ne_bytes();
    // SAFETY: the callers' options each take a DWORD, and `on` is one, with
    // its length.
    check_socket(unsafe { setsockopt(raw(socket)?, level, option, on.as_ptr(), 4) })
}

/// Whether a receiving socket's `error` is about one datagram, and leaves the
/// socket as it was: one longer than the buffer, or an ICMP message that
/// Windows reports as an error, which anyone on the network can forge.
fn is_about_one_datagram(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(WSAEMSGSIZE | WSAECONNRESET | WSAENETRESET)
    )
}

/// A datagram [`Receiver::receive`] took; its payload is in the caller's
/// buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// Its source address.
    pub source: Ipv4Addr,
    /// The destination address in its IP header, and the interface it arrived
    /// on.
    pub info: Option<(Ipv4Addr, u32)>,
    /// Its IP TTL.
    pub ttl: Option<i32>,
    /// The bytes of its payload.
    pub len: usize,
}

/// A socket that [`describe`] has set up, to receive with.
#[derive(Debug)]
pub struct Receiver<S> {
    socket: S,
    /// `WSARecvMsg`, which a socket's provider gives by a question of its own.
    receive: LPFN_WSARECVMSG,
}

impl<S: AsSocket> Receiver<S> {
    /// Receives with `socket`.
    ///
    /// # Errors
    /// The system's refusal.
    pub fn new(socket: S) -> io::Result<Self> {
        let question = WSAID_WSARECVMSG;
        let mut receive: LPFN_WSARECVMSG = None;
        let mut written = 0;
        // SAFETY: the question is a GUID and its answer a pointer to a function
        // of the type that GUID stands for, or null; both are live, with their
        // lengths. Without an OVERLAPPED the call is synchronous.
        check_socket(unsafe {
            WSAIoctl(
                raw(socket.as_socket())?,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&raw const question).cast(),
                size::<GUID>()?,
                (&raw mut receive).cast(),
                size::<LPFN_WSARECVMSG>()?,
                &raw mut written,
                ptr::null_mut(),
                None,
            )
        })?;
        Ok(Self { socket, receive })
    }

    /// The socket.
    pub fn socket(&self) -> &S {
        &self.socket
    }

    /// Takes the next datagram, or `None` for one that was longer than `buffer`,
    /// had more control messages than were asked for, or is not IPv4's, and for
    /// an ICMP message.
    ///
    /// # Errors
    /// The system's refusal; `WouldBlock` when none waits and the socket does
    /// not block.
    pub fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<Datagram>> {
        let receive = self.receive.ok_or(io::ErrorKind::Unsupported)?;
        let mut source = SOCKADDR_INET::default();
        let mut buffers = WSABUF {
            len: u32::try_from(buffer.len()).unwrap_or(u32::MAX),
            buf: buffer.as_mut_ptr(),
        };
        // Words, since the system writes headers in place. More than the two
        // messages take.
        let mut words = [0_u64; 8];
        let mut message = WSAMSG {
            name: (&raw mut source).cast(),
            namelen: size::<SOCKADDR_INET>()?.cast_signed(),
            lpBuffers: &raw mut buffers,
            dwBufferCount: 1,
            Control: WSABUF {
                len: size::<[u64; 8]>()?,
                buf: (&raw mut words).cast(),
            },
            dwFlags: 0,
        };
        let mut len = 0;
        // SAFETY: `message` points to live buffers of the lengths it gives, all
        // of which outlive the call: without an OVERLAPPED it is synchronous.
        // The function is the one the socket's own provider gave.
        let result = check_socket(unsafe {
            receive(
                raw(self.socket.as_socket())?,
                &raw mut message,
                &raw mut len,
                ptr::null_mut(),
                None,
            )
        });
        match result {
            Err(e) if is_about_one_datagram(&e) => return Ok(None),
            result => result?,
        }
        let Some(IpAddr::V4(source)) = from_native(&source) else {
            return Ok(None);
        };
        if message.dwFlags & (MSG_TRUNC | MSG_CTRUNC) != 0 {
            return Ok(None);
        }
        let mut datagram = Datagram {
            source,
            info: None,
            ttl: None,
            len: usize::try_from(len).map_err(io::Error::other)?,
        };
        let mut bytes = [0; 64];
        for (to, word) in bytes.as_chunks_mut().0.iter_mut().zip(words) {
            *to = word.to_ne_bytes();
        }
        let written = usize::try_from(message.Control.len).map_err(io::Error::other)?;
        for message in control::messages(bytes.get(..written).unwrap_or_default()) {
            match (message.level, message.kind) {
                (IPPROTO_IP, IP_PKTINFO) => datagram.info = control::packet_info(message.data),
                (IPPROTO_IP, IP_TTL | IP_RECVTTL) => {
                    datagram.ttl = message.data.try_into().ok().map(i32::from_ne_bytes);
                }
                _ => {}
            }
        }
        Ok(Some(datagram))
    }
}

/// Sends `payload` to `to` by `socket`, an IPv4 one, out of `interface` and
/// from its address `from`.
///
/// # Errors
/// The system's refusal; `WouldBlock` when its queue is full and the socket
/// does not block.
pub fn send(
    socket: BorrowedSocket<'_>,
    payload: &[u8],
    interface: u32,
    from: Ipv4Addr,
    to: SocketAddrV4,
) -> io::Result<()> {
    let mut to = ipv4(*to.ip(), to.port());
    let mut buffers = WSABUF {
        len: u32::try_from(payload.len()).map_err(io::Error::other)?,
        buf: payload.as_ptr().cast_mut(),
    };
    let info = control::write(Message {
        level: IPPROTO_IP,
        kind: IP_PKTINFO,
        data: &control::packet_info_bytes(from, interface),
    });
    // Words, since the system reads the header in place.
    let mut words: Vec<u64> = info
        .chunks(8)
        .map(|chunk| {
            let mut word = [0; 8];
            word.iter_mut()
                .zip(chunk)
                .for_each(|(to, from)| *to = *from);
            u64::from_ne_bytes(word)
        })
        .collect();
    let message = WSAMSG {
        name: (&raw mut to).cast(),
        namelen: size::<SOCKADDR_IN>()?.cast_signed(),
        lpBuffers: &raw mut buffers,
        dwBufferCount: 1,
        Control: WSABUF {
            len: u32::try_from(info.len()).map_err(io::Error::other)?,
            buf: words.as_mut_ptr().cast(),
        },
        dwFlags: 0,
    };
    let mut sent = 0;
    // SAFETY: `message` points to live buffers of the lengths it gives, which
    // the call only reads and which outlive it: without an OVERLAPPED it is
    // synchronous.
    check_socket(unsafe {
        WSASendMsg(
            raw(socket)?,
            &raw const message,
            0,
            &raw mut sent,
            ptr::null_mut(),
            None,
        )
    })
}

/// The entry of the routing table that leads to an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// The interface it leaves by.
    pub interface: u32,
    /// The gateway it goes through, if any.
    pub gateway: Option<IpAddr>,
    /// The prefix it is for: its address and length.
    pub prefix: (IpAddr, u8),
}

/// The route a socket bound to `source`, or to no address, takes to
/// `destination`.
///
/// # Errors
/// `InvalidInput` when one is an IPv4 address and the other an IPv6 one, whose
/// source the system would ignore; or the system's refusal, as when there is no
/// route.
pub fn route(source: Option<IpAddr>, destination: IpAddr) -> io::Result<Route> {
    if source.is_some_and(|source| source.is_ipv4() != destination.is_ipv4()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let source = source.map(to_native);
    let destination = to_native(destination);
    let mut row = MIB_IPFORWARD_ROW2::default();
    let mut best_source = SOCKADDR_INET::default();
    // SAFETY: every pointer is null, where the call allows it, or to a live
    // structure of its type; it writes only the last two.
    check(unsafe {
        GetBestRoute2(
            ptr::null(),
            0,
            source.as_ref().map_or(ptr::null(), ptr::from_ref),
            &raw const destination,
            0,
            &raw mut row,
            &raw mut best_source,
        )
    })?;
    let no_address = || io::Error::other("a route without an address");
    let prefix = from_native(&row.DestinationPrefix.Prefix).ok_or_else(no_address)?;
    let next = from_native(&row.NextHop).ok_or_else(no_address)?;
    Ok(Route {
        interface: row.InterfaceIndex,
        gateway: reading::gateway(next),
        prefix: (prefix, row.DestinationPrefix.PrefixLength),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test code")]
mod tests;
