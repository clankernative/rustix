//! Strict, owned Linux per-packet process-handle reception.

#![allow(unsafe_code)]

use super::{RecvFlags, ReturnFlags};
use crate::backend::{self, c};
use crate::fd::{AsFd, BorrowedFd, FromRawFd, OwnedFd};
use crate::io::{self, IoSliceMut};
use crate::net::{sockopt, AddressFamily, SocketType};
use core::fmt;
use core::mem::size_of;
use core::num::NonZeroU32;

// linux_raw and libc expose these ABI constants with different integer types.
const SOL_SOCKET: i32 = c::SOL_SOCKET as i32;
const SCM_RIGHTS: i32 = c::SCM_RIGHTS as i32;
const SCM_CREDENTIALS: i32 = c::SCM_CREDENTIALS as i32;
const SCM_PIDFD: i32 = c::SCM_PIDFD as i32;

/// Numeric visibility in the receiving process's PID namespace. This is data,
/// not proof of the task which executed a send or of its current authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelPidVisibility {
    /// A positive PID visible in the receiver's namespace.
    Visible(NonZeroU32),
    /// The kernel returned PID zero, for example for an invisible ancestor.
    NotVisible,
}

/// Checked ancillary credential data. These are not current effective IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelCredentialsData {
    /// Numeric PID visibility, never an owning process identity.
    pub process: KernelPidVisibility,
    /// Kernel-reported credential user ID, not current effective authority.
    pub user: u32,
    /// Kernel-reported credential group ID, not current effective authority.
    pub group: u32,
}

/// One complete packet and uniquely owned kernel process handle.
///
/// The handle may already be stale. Explicit sender credentials may affect
/// which process it refers to. This type authenticates neither an endpoint nor
/// the syscall writer, workload, image, sending thread, or role.
pub struct ReceivedPidfdPacket {
    /// Number of payload bytes received.
    pub bytes: usize,
    /// Kernel return flags, excluding any admitted truncation.
    pub flags: ReturnFlags,
    /// Uniquely owned process handle; no liveness or sender qualification.
    pub process: OwnedFd,
    /// Checked ancillary integer data.
    pub credentials: KernelCredentialsData,
}

/// The exact number of transferred descriptors admitted by the separate
/// rights-bearing packet receiver. No unbounded or caller-buffer mode exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidfdRightsCount {
    /// Exactly one transferred descriptor.
    One,
    /// Exactly two transferred descriptors.
    Two,
}

impl PidfdRightsCount {
    fn count(self) -> usize {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }
}

/// Uniquely owned transferred descriptors. Their type, creator, relationship,
/// liveness and authority have not been checked by this mechanical receiver.
pub enum ReceivedPidfdRights {
    /// One transferred descriptor.
    One(OwnedFd),
    /// Two transferred descriptors, in the order supplied by the kernel.
    Two([OwnedFd; 2]),
}

/// One kernel process packet and its separately transferred descriptors.
///
/// This is not sender/workload authentication. Explicit credentials can affect
/// which process the PIDFD denotes; the rights may refer to unrelated objects.
pub struct ReceivedPidfdRightsPacket {
    /// The original owned process handle and checked integer credential DATA.
    pub packet: ReceivedPidfdPacket,
    /// The exact requested number of uniquely owned transferred descriptors.
    pub rights: ReceivedPidfdRights,
}

/// The only ancillary grammars admitted by a retained receive attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidfdReceiveProfile {
    /// One PIDFD and credentials, with no transferred rights.
    NoRights,
    /// One PIDFD, credentials and exactly one transferred right.
    OneRight,
    /// One PIDFD, credentials and exactly two transferred rights.
    TwoRights,
    /// One PIDFD, credentials and exactly four transferred rights, for a
    /// fixed courier packet. This does not validate the rights' object types,
    /// relationships, liveness, creator or authority.
    FourRights,
}

/// A complete strictly validated packet, with no authentication implied.
pub enum ReceivedPidfdTransferPacket {
    /// The no-rights grammar; unexpected rights were refused.
    NoRights(ReceivedPidfdPacket),
    /// The exact one- or two-right grammar selected before reception.
    Rights(ReceivedPidfdRightsPacket),
    /// The exact four-right retained courier grammar. The older separate
    /// rights receiver still admits only its existing one- or two-right counts.
    FourRights {
        /// The original owned process handle and checked credential DATA.
        packet: ReceivedPidfdPacket,
        /// Four uniquely owned descriptors in their original kernel order.
        /// No object type or native relationship has been authenticated.
        rights: [OwnedFd; 4],
    },
}

/// One preinstalled, one-shot strict process/rights reception owner.
///
/// Unlike [`recv_pidfd_rights_packet`], this owner retains every recognized
/// installed descriptor when validation fails or unwinds. Keep the whole
/// attempt until any independent caller postchecks have finished. Early drop
/// still closes its descriptors; this is resource custody, not authentication.
/// No raw control buffer or individual-descriptor getter is exposed; only the
/// complete validated packet can be moved out once.
pub struct PidfdReceiveAttempt {
    control: KernelPidfdControl,
    phase: ReceiveAttemptPhase,
}

enum ReceiveAttemptPhase {
    Fresh,
    Refused,
    Validated(ValidatedReceiveData),
    Extracted,
}

impl PidfdReceiveAttempt {
    /// Construct empty resource storage before any socket or descriptor work.
    pub fn new() -> Self {
        Self {
            control: KernelPidfdControl::new(),
            phase: ReceiveAttemptPhase::Fresh,
        }
    }

    /// Spend the attempt before the same strict, single nonblocking receive.
    ///
    /// All failures, including an unsent `EAGAIN`, permanently refuse this
    /// attempt. A consumed packet is never retried. Payload and ancillary
    /// validation for the no/one/two-right profiles use the same strict grammar
    /// as [`recv_pidfd_packet`] or [`recv_pidfd_rights_packet`]. The fixed
    /// four-right grammar is retained-only; the older separate receiver still
    /// refuses four. Descriptors remain inside this owner during every fallible
    /// check and on error. The no-rights profile retains its PIDFD on refusal.
    pub fn receive_once<Fd: AsFd>(
        &mut self,
        socket: Fd,
        payload: &mut [IoSliceMut<'_>],
        profile: PidfdReceiveProfile,
    ) -> Result<(), RecvPidfdError> {
        let previous = core::mem::replace(&mut self.phase, ReceiveAttemptPhase::Refused);
        if !matches!(previous, ReceiveAttemptPhase::Fresh) {
            return Err(RecvPidfdError::AttemptSpent);
        }
        let (bytes, flags) = receive_control(socket.as_fd(), payload, &mut self.control)?;
        self.validate_received_data(bytes, flags, profile)
    }

    fn validate_received_data(
        &mut self,
        bytes: usize,
        flags: ReturnFlags,
        profile: PidfdReceiveProfile,
    ) -> Result<(), RecvPidfdError> {
        self.phase = ReceiveAttemptPhase::Refused;
        let validated = validate_receive_packet(bytes, flags, &self.control, profile)?;
        self.phase = ReceiveAttemptPhase::Validated(validated);
        Ok(())
    }

    /// Move the complete successfully validated packet exactly once.
    ///
    /// This performs only private ownership/phase moves: no syscall,
    /// allocation, validation or callback. Install the whole returned packet
    /// in the caller's same outer resource owner before fallible native work.
    /// A failed or repeated extraction returns `None` and cannot restore a
    /// refused attempt. Remaining control storage stays owned until later drop.
    pub fn take_validated_data(&mut self) -> Option<ReceivedPidfdTransferPacket> {
        match core::mem::replace(&mut self.phase, ReceiveAttemptPhase::Refused) {
            ReceiveAttemptPhase::Validated(validated) => {
                let packet = take_received_packet(&mut self.control, validated);
                self.phase = ReceiveAttemptPhase::Extracted;
                Some(packet)
            }
            _ => None,
        }
    }

    /// Permanently deny extraction/reception without releasing owned resources.
    /// The outer caller uses this after its own independent failure or unwind.
    pub fn refuse(&mut self) {
        self.phase = ReceiveAttemptPhase::Refused;
    }
}

impl Default for PidfdReceiveAttempt {
    fn default() -> Self {
        Self::new()
    }
}

/// Reception or strict ancillary validation failed. Validation errors may
/// follow a consumed packet; they must not be treated as an unconsumed retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecvPidfdError {
    /// A retained reception attempt was already spent or refused.
    AttemptSpent,
    /// A socket or descriptor operation failed.
    Io(io::Errno),
    /// The borrowed descriptor was not a Unix sequence-packet socket.
    SocketProfile,
    /// No nonempty payload destination was supplied.
    EmptyPayloadBuffer,
    /// The peer closed, or supplied a zero-byte protocol packet.
    ClosedOrEmptyPacket,
    /// The payload or ancillary data was truncated.
    Truncated,
    /// Ancillary framing, length, or errno data was invalid.
    MalformedAncillary,
    /// An unadmitted ancillary message, including rights, was present.
    UnexpectedAncillary,
    /// The required process handle was absent.
    MissingProcess,
    /// More than one process message was present.
    DuplicateProcess,
    /// The kernel reported an error instead of installing a process handle.
    SenderUnavailable(io::Errno),
    /// Required credential data was absent.
    MissingCredentials,
    /// More than one credentials message was present.
    DuplicateCredentials,
    /// Credential size or integer values were unavailable or invalid.
    MalformedCredentials,
    /// The received descriptor lacked close-on-exec.
    DescriptorNotCloexec,
    /// The separate rights-bearing receiver required exactly one rights
    /// message of the selected size. It was missing, duplicated or mismatched.
    RightsCountMismatch,
}

impl fmt::Display for RecvPidfdError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "PIDFD packet reception failed: {self:?}")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for RecvPidfdError {}

/// Receive exactly one nonempty AF_UNIX SOCK_SEQPACKET packet, with exactly one
/// SCM_PIDFD and SCM_CREDENTIALS message. Other ancillary types refuse.
///
/// This performs one nonblocking `recvmsg`, forcing `MSG_CMSG_CLOEXEC` and
/// `MSG_DONTWAIT`; it never peeks. Enable `SO_PASSCRED` and `SO_PASSPIDFD` before
/// the exchange. Every recognized installed process/rights descriptor is owned
/// internally before validation and is closed on refusal or early drop.
/// Kernel support for `SO_PASSPIDFD` is required; probe the socket option rather
/// than inferring support from the kernel version, since backports may differ.
///
/// PIDFD descriptor zero is valid. Credential PID zero is instead represented
/// as unavailable numeric data, without ever constructing an invalid `Pid`.
/// No caller-supplied raw control buffer is accepted. The socket is borrowed
/// and is never closed by this operation.
pub fn recv_pidfd_packet<Fd: AsFd>(
    socket: Fd,
    payload: &mut [IoSliceMut<'_>],
) -> Result<ReceivedPidfdPacket, RecvPidfdError> {
    let mut control = KernelPidfdControl::new();
    let (bytes, flags) = receive_control(socket.as_fd(), payload, &mut control)?;
    decode_packet(bytes, flags, &mut control)
}

fn receive_control(
    socket: BorrowedFd<'_>,
    payload: &mut [IoSliceMut<'_>],
    control: &mut KernelPidfdControl,
) -> Result<(usize, ReturnFlags), RecvPidfdError> {
    if sockopt::socket_type(socket).map_err(RecvPidfdError::Io)? != SocketType::SEQPACKET
        || sockopt::socket_domain(socket).map_err(RecvPidfdError::Io)? != AddressFamily::UNIX
    {
        return Err(RecvPidfdError::SocketProfile);
    }
    if !payload.iter().any(|slice| {
        #[cfg(feature = "std")]
        {
            slice.len() != 0
        }
        #[cfg(not(feature = "std"))]
        {
            slice.as_slice().len() != 0
        }
    }) {
        return Err(RecvPidfdError::EmptyPayloadBuffer);
    }
    let (bytes, flags) = backend::net::syscalls::recvmsg_pidfd(
        socket,
        payload,
        control,
        RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
    )
    .map_err(RecvPidfdError::Io)?;
    Ok((bytes, flags))
}

/// Receive one nonempty AF_UNIX SOCK_SEQPACKET packet with exactly one
/// SCM_PIDFD, one SCM_CREDENTIALS and one SCM_RIGHTS message containing the
/// selected one or two descriptors. All other ancillary messages refuse.
///
/// Unlike [`recv_pidfd_packet`], this separate API explicitly admits bounded
/// rights. The strict receiver is unchanged and continues to refuse rights.
/// This performs exactly one nonblocking receive, forces MSG_CMSG_CLOEXEC and
/// MSG_DONTWAIT, never peeks and borrows rather than closes the socket. Enable
/// SO_PASSCRED and SO_PASSPIDFD first. A refusal may follow a consumed packet;
/// it is not an unconsumed retry indication.
///
/// Every recognized installed descriptor is owned before fallible validation
/// and closed on refusal or early drop, including excess rights. Descriptor
/// zero is valid; credential PID zero remains unavailable numeric DATA. Caller
/// code must independently authenticate the forwarder and validate every
/// transferred object's type, relationship and permitted use. Neither integer
/// credentials nor a received PIDFD proves syscall writer, workload or role.
pub fn recv_pidfd_rights_packet<Fd: AsFd>(
    socket: Fd,
    payload: &mut [IoSliceMut<'_>],
    expected: PidfdRightsCount,
) -> Result<ReceivedPidfdRightsPacket, RecvPidfdError> {
    let mut control = KernelPidfdControl::new();
    let (bytes, flags) = receive_control(socket.as_fd(), payload, &mut control)?;
    decode_rights_packet(bytes, flags, &mut control, expected)
}

// Linux SCM_MAX_FD rights, one PIDFD, and one credentials record. Unexpected
// rights are refused, but storage still permits complete ownership cleanup.
const CONTROL_CAPACITY: usize = crate::cmsg_space!(ScmRights(253), ScmRights(1), ScmCredentials(1));

#[repr(C)]
struct Storage {
    _align: [c::cmsghdr; 0],
    _word_align: [usize; 0],
    bytes: [u8; CONTROL_CAPACITY],
}

/// Private kernel-receive owner, never constructed from a caller byte slice.
/// The zeroed storage also initializes padding not written by the kernel.
pub(crate) struct KernelPidfdControl {
    storage: Storage,
    initialized: usize,
    capacity_limit: usize,
}

#[derive(Clone, Copy)]
struct Record {
    level: i32,
    kind: i32,
    payload: usize,
    length: usize,
    next: usize,
}

impl KernelPidfdControl {
    fn new() -> Self {
        Self {
            storage: Storage {
                _align: [],
                _word_align: [],
                bytes: [0; CONTROL_CAPACITY],
            },
            initialized: 0,
            capacity_limit: CONTROL_CAPACITY,
        }
    }

    pub(crate) fn pointer(&mut self) -> *mut u8 {
        self.storage.bytes.as_mut_ptr()
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity_limit
    }

    /// # Safety
    /// A successful kernel receive must have initialized this bounded range,
    /// with kernel CMSG framing and ownership of each installed SCM_PIDFD and
    /// SCM_RIGHTS descriptor. No previous receive may still occupy this owner.
    /// After a successful syscall this must precede any fallible parsing.
    pub(crate) unsafe fn received(&mut self, initialized: usize) {
        self.initialized = initialized;
    }

    fn record(&self, cursor: usize) -> Result<Option<Record>, RecvPidfdError> {
        if self.initialized > self.capacity() {
            return Err(RecvPidfdError::MalformedAncillary);
        }
        if cursor == self.initialized {
            return Ok(None);
        }
        let remaining = self
            .initialized
            .checked_sub(cursor)
            .ok_or(RecvPidfdError::MalformedAncillary)?;
        if remaining < size_of::<c::cmsghdr>() {
            return Err(RecvPidfdError::MalformedAncillary);
        }
        // SAFETY: The complete integer-only header lies in initialized zeroed
        // storage. Unaligned reading avoids creating an aligned reference.
        let header = unsafe {
            self.storage
                .bytes
                .as_ptr()
                .add(cursor)
                .cast::<c::cmsghdr>()
                .read_unaligned()
        };
        let length = header.cmsg_len as usize;
        // CMSG layout follows the backend ABI, not align_of(cmsghdr): on
        // 64-bit musl the header aligns to four but CMSG records align to eight.
        // SAFETY: Integer-only ABI size computation; no pointers are read.
        let header_length = unsafe { c::CMSG_LEN(0) } as usize;
        if length < header_length || length > remaining {
            return Err(RecvPidfdError::MalformedAncillary);
        }
        let payload_length = length - header_length;
        // SAFETY: The validated payload is bounded by the small fixed control
        // capacity, so its ABI integer conversion and CMSG_SPACE cannot overflow.
        let aligned = unsafe { c::CMSG_SPACE(payload_length as _) } as usize;
        let next = cursor
            .checked_add(aligned)
            .ok_or(RecvPidfdError::MalformedAncillary)?
            .min(self.initialized);
        Ok(Some(Record {
            level: header.cmsg_level as i32,
            kind: header.cmsg_type as i32,
            payload: cursor + header_length,
            length: payload_length,
            next,
        }))
    }

    fn integer(&self, offset: usize) -> i32 {
        // Only validated complete int payload slots call this helper.
        let mut bytes = [0; size_of::<i32>()];
        bytes.copy_from_slice(&self.storage.bytes[offset..offset + size_of::<i32>()]);
        i32::from_ne_bytes(bytes)
    }

    fn take_descriptor(&mut self, offset: usize) -> OwnedFd {
        let raw = self.integer(offset);
        // The private caller has established a newly installed nonnegative
        // kernel descriptor in this slot. Mark it consumed before transfer.
        self.storage.bytes[offset..offset + size_of::<i32>()]
            .copy_from_slice(&(-1_i32).to_ne_bytes());
        // SAFETY: Only this guard owned this installed FD. Its slot is now
        // consumed, so neither the guard nor another parse can close it again.
        unsafe { OwnedFd::from_raw_fd(raw) }
    }

    fn descriptor_cloexec(&self, offset: usize) -> Result<(), RecvPidfdError> {
        let raw = self.integer(offset);
        // SAFETY: Only the private validator calls this after proving a
        // complete nonnegative installed kernel descriptor in this slot. This
        // shared borrow cannot outlive or move the owning control storage.
        let descriptor = unsafe { BorrowedFd::borrow_raw(raw) };
        if !io::fcntl_getfd(descriptor)
            .map_err(RecvPidfdError::Io)?
            .contains(io::FdFlags::CLOEXEC)
        {
            return Err(RecvPidfdError::DescriptorNotCloexec);
        }
        Ok(())
    }
}

impl Drop for KernelPidfdControl {
    fn drop(&mut self) {
        let mut cursor = 0;
        while let Ok(Some(record)) = self.record(cursor) {
            cursor = record.next;
            if record.level != SOL_SOCKET {
                continue;
            }
            let descriptors = if record.kind == SCM_RIGHTS {
                record.length / size_of::<i32>()
            } else if record.kind == SCM_PIDFD && record.length >= size_of::<i32>() {
                1
            } else {
                0
            };
            for index in 0..descriptors {
                let offset = record.payload + index * size_of::<i32>();
                if self.integer(offset) >= 0 {
                    drop(self.take_descriptor(offset));
                }
            }
        }
    }
}

#[repr(C)]
struct RawUCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn credentials(raw: RawUCred) -> Result<KernelCredentialsData, RecvPidfdError> {
    if raw.pid < 0 || raw.uid == u32::MAX || raw.gid == u32::MAX {
        return Err(RecvPidfdError::MalformedCredentials);
    }
    let process = match NonZeroU32::new(raw.pid as u32) {
        Some(process) => KernelPidVisibility::Visible(process),
        None => KernelPidVisibility::NotVisible,
    };
    Ok(KernelCredentialsData {
        process,
        user: raw.uid,
        group: raw.gid,
    })
}

fn decode_packet(
    bytes: usize,
    flags: ReturnFlags,
    control: &mut KernelPidfdControl,
) -> Result<ReceivedPidfdPacket, RecvPidfdError> {
    let validated = validate_receive_packet(bytes, flags, control, PidfdReceiveProfile::NoRights)?;
    match take_received_packet(control, validated) {
        ReceivedPidfdTransferPacket::NoRights(packet) => Ok(packet),
        ReceivedPidfdTransferPacket::Rights(_) | ReceivedPidfdTransferPacket::FourRights { .. } => {
            unreachable!("validated no-rights profile")
        }
    }
}

// Uses only the existing private kernel-owned control guard. No caller bytes
// or new unsafe parsing path is introduced. The old decoder is not relaxed.
fn decode_rights_packet(
    bytes: usize,
    flags: ReturnFlags,
    control: &mut KernelPidfdControl,
    expected: PidfdRightsCount,
) -> Result<ReceivedPidfdRightsPacket, RecvPidfdError> {
    let profile = match expected {
        PidfdRightsCount::One => PidfdReceiveProfile::OneRight,
        PidfdRightsCount::Two => PidfdReceiveProfile::TwoRights,
    };
    let validated = validate_receive_packet(bytes, flags, control, profile)?;
    match take_received_packet(control, validated) {
        ReceivedPidfdTransferPacket::Rights(packet) => Ok(packet),
        ReceivedPidfdTransferPacket::NoRights(_)
        | ReceivedPidfdTransferPacket::FourRights { .. } => {
            unreachable!("validated one- or two-right profile")
        }
    }
}

struct ValidatedReceiveData {
    bytes: usize,
    flags: ReturnFlags,
    process: usize,
    identity: KernelCredentialsData,
    rights: ValidatedRightsSlots,
}

enum ValidatedRightsSlots {
    NoRights,
    One(usize),
    Two([usize; 2]),
    Four([usize; 4]),
}

fn validate_receive_packet(
    bytes: usize,
    flags: ReturnFlags,
    control: &KernelPidfdControl,
    profile: PidfdReceiveProfile,
) -> Result<ValidatedReceiveData, RecvPidfdError> {
    let mut issue = if flags.intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC) {
        Some(RecvPidfdError::Truncated)
    } else if bytes == 0 {
        Some(RecvPidfdError::ClosedOrEmptyPacket)
    } else {
        None
    };
    let mut cursor = 0;
    let mut process = None;
    let mut process_count = 0;
    let mut identity = None;
    let mut credentials_count = 0;
    let mut rights_count = 0;
    let mut rights = [None; 4];
    loop {
        let record = match control.record(cursor) {
            Ok(Some(record)) => record,
            Ok(None) => break,
            Err(error) => {
                issue.get_or_insert(error);
                break;
            }
        };
        cursor = record.next;
        if record.level != SOL_SOCKET {
            issue.get_or_insert(RecvPidfdError::UnexpectedAncillary);
            continue;
        }
        match record.kind {
            SCM_PIDFD => {
                process_count += 1;
                if process_count > 1 {
                    issue.get_or_insert(RecvPidfdError::DuplicateProcess);
                }
                if record.length != size_of::<i32>() {
                    issue.get_or_insert(RecvPidfdError::MalformedAncillary);
                    continue;
                }
                let raw = control.integer(record.payload);
                if raw >= 0 {
                    process = Some(record.payload);
                } else if let Some(errno) =
                    raw.checked_neg().filter(|errno| (1..=4095).contains(errno))
                {
                    issue.get_or_insert(RecvPidfdError::SenderUnavailable(
                        io::Errno::from_raw_os_error(errno),
                    ));
                } else {
                    issue.get_or_insert(RecvPidfdError::MalformedAncillary);
                }
            }
            SCM_CREDENTIALS => {
                credentials_count += 1;
                if credentials_count > 1 {
                    issue.get_or_insert(RecvPidfdError::DuplicateCredentials);
                }
                if record.length != size_of::<RawUCred>() {
                    issue.get_or_insert(RecvPidfdError::MalformedCredentials);
                    continue;
                }
                // Linux ucred is three 32-bit integer fields. integer() reads
                // byte arrays, without forming raw pointers or NonZero values.
                let raw = RawUCred {
                    pid: control.integer(record.payload),
                    uid: control.integer(record.payload + 4) as u32,
                    gid: control.integer(record.payload + 8) as u32,
                };
                match credentials(raw) {
                    Ok(value) => identity = Some(value),
                    Err(error) => {
                        issue.get_or_insert(error);
                    }
                }
            }
            SCM_RIGHTS => {
                let expected = match profile {
                    PidfdReceiveProfile::NoRights => {
                        issue.get_or_insert(RecvPidfdError::UnexpectedAncillary);
                        continue;
                    }
                    PidfdReceiveProfile::OneRight => PidfdRightsCount::One.count(),
                    PidfdReceiveProfile::TwoRights => PidfdRightsCount::Two.count(),
                    PidfdReceiveProfile::FourRights => 4,
                };
                rights_count += 1;
                if rights_count > 1 || record.length != expected * size_of::<i32>() {
                    issue.get_or_insert(RecvPidfdError::RightsCountMismatch);
                    continue;
                }
                for (index, slot) in rights.iter_mut().enumerate().take(expected) {
                    let offset = record.payload + index * size_of::<i32>();
                    if control.integer(offset) < 0 {
                        issue.get_or_insert(RecvPidfdError::MalformedAncillary);
                    } else {
                        *slot = Some(offset);
                    }
                }
            }
            _ => {
                issue.get_or_insert(RecvPidfdError::UnexpectedAncillary);
            }
        }
    }
    if let Some(error) = issue {
        return Err(error);
    }
    let process = process.ok_or(RecvPidfdError::MissingProcess)?;
    let identity = identity.ok_or(RecvPidfdError::MissingCredentials)?;
    let rights = match profile {
        PidfdReceiveProfile::NoRights => ValidatedRightsSlots::NoRights,
        PidfdReceiveProfile::OneRight
        | PidfdReceiveProfile::TwoRights
        | PidfdReceiveProfile::FourRights => {
            let first = rights[0].ok_or(RecvPidfdError::RightsCountMismatch)?;
            if rights_count != 1 {
                return Err(RecvPidfdError::RightsCountMismatch);
            }
            match profile {
                PidfdReceiveProfile::TwoRights => ValidatedRightsSlots::Two([
                    first,
                    rights[1].ok_or(RecvPidfdError::RightsCountMismatch)?,
                ]),
                PidfdReceiveProfile::FourRights => ValidatedRightsSlots::Four([
                    first,
                    rights[1].ok_or(RecvPidfdError::RightsCountMismatch)?,
                    rights[2].ok_or(RecvPidfdError::RightsCountMismatch)?,
                    rights[3].ok_or(RecvPidfdError::RightsCountMismatch)?,
                ]),
                _ => ValidatedRightsSlots::One(first),
            }
        }
    };
    control.descriptor_cloexec(process)?;
    match rights {
        ValidatedRightsSlots::NoRights => {}
        ValidatedRightsSlots::One(first) => control.descriptor_cloexec(first)?,
        ValidatedRightsSlots::Two([first, second]) => {
            control.descriptor_cloexec(first)?;
            control.descriptor_cloexec(second)?;
        }
        ValidatedRightsSlots::Four(slots) => {
            for slot in slots {
                control.descriptor_cloexec(slot)?;
            }
        }
    }
    Ok(ValidatedReceiveData {
        bytes,
        flags,
        process,
        identity,
        rights,
    })
}

fn take_received_packet(
    control: &mut KernelPidfdControl,
    validated: ValidatedReceiveData,
) -> ReceivedPidfdTransferPacket {
    let packet = ReceivedPidfdPacket {
        bytes: validated.bytes,
        flags: validated.flags,
        process: control.take_descriptor(validated.process),
        credentials: validated.identity,
    };
    match validated.rights {
        ValidatedRightsSlots::NoRights => ReceivedPidfdTransferPacket::NoRights(packet),
        ValidatedRightsSlots::One(first) => {
            ReceivedPidfdTransferPacket::Rights(ReceivedPidfdRightsPacket {
                packet,
                rights: ReceivedPidfdRights::One(control.take_descriptor(first)),
            })
        }
        ValidatedRightsSlots::Two([first, second]) => {
            ReceivedPidfdTransferPacket::Rights(ReceivedPidfdRightsPacket {
                packet,
                rights: ReceivedPidfdRights::Two([
                    control.take_descriptor(first),
                    control.take_descriptor(second),
                ]),
            })
        }
        ValidatedRightsSlots::Four([first, second, third, fourth]) => {
            ReceivedPidfdTransferPacket::FourRights {
                packet,
                rights: [
                    control.take_descriptor(first),
                    control.take_descriptor(second),
                    control.take_descriptor(third),
                    control.take_descriptor(fourth),
                ],
            }
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::fd::{AsRawFd, IntoRawFd};
    use crate::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags};
    use core::mem::MaybeUninit;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    // These controls synthesize valid CMSG framing from owned socket FDs. They
    // exercise cleanup, not actual PIDFD semantics or sender attribution.
    unsafe fn record(control: &mut KernelPidfdControl, kind: i32, payload: &[u8]) {
        let offset = control.initialized;
        // SAFETY: These integer-only backend ABI helpers use bounded lengths.
        let header_length = unsafe { c::CMSG_LEN(0) } as usize;
        let length = unsafe { c::CMSG_LEN(payload.len() as _) } as usize;
        let end = offset + unsafe { c::CMSG_SPACE(payload.len() as _) } as usize;
        assert!(end <= control.capacity());
        // SAFETY: C integer header storage is zero-initializable, including
        // libc64-musl's explicit __pad1 and any private backend padding.
        let mut header: c::cmsghdr = unsafe { core::mem::zeroed() };
        header.cmsg_len = length as _;
        header.cmsg_level = SOL_SOCKET as _;
        header.cmsg_type = kind as _;
        // SAFETY: Aligned/initialized test storage; the caller transfers every
        // nonnegative descriptor contained by a known descriptor-bearing kind.
        unsafe {
            control
                .storage
                .bytes
                .as_mut_ptr()
                .add(offset)
                .cast::<c::cmsghdr>()
                .write_unaligned(header);
        }
        control.storage.bytes[offset + header_length..offset + length].copy_from_slice(payload);
        control.initialized = end;
    }

    fn owned_record(control: &mut KernelPidfdControl, kind: i32, owned: OwnedFd) {
        // SAFETY: A fixed int-sized ABI computation cannot overflow.
        let end = control.initialized + unsafe { c::CMSG_SPACE(size_of::<i32>() as _) } as usize;
        assert!(end <= control.capacity());
        let raw = owned.into_raw_fd();
        // SAFETY: The actual uniquely owned FD is transferred to this private
        // test control guard, which closes it unless extracted on success.
        unsafe {
            record(control, kind, &raw.to_ne_bytes());
        }
    }

    fn credential_record(control: &mut KernelPidfdControl, pid: i32) {
        let mut payload = [0; 12];
        payload[..4].copy_from_slice(&pid.to_ne_bytes());
        payload[4..8].copy_from_slice(&1_u32.to_ne_bytes());
        payload[8..].copy_from_slice(&2_u32.to_ne_bytes());
        // SAFETY: Integer-only data; no descriptor ownership is fabricated.
        unsafe {
            record(control, SCM_CREDENTIALS, &payload);
        }
    }

    fn endpoint() -> (OwnedFd, UnixStream) {
        let (owned, peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        (owned.into(), peer)
    }

    fn closed(mut peer: UnixStream) {
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).unwrap(), 0, "owned endpoint leaked");
    }

    fn test_command_for(
        executable: &std::path::Path,
        target: Option<&std::ffi::OsStr>,
        runner: impl FnOnce(&str) -> Option<std::ffi::OsString>,
    ) -> std::io::Result<std::process::Command> {
        let configured = match target {
            Some(target) => {
                let target = target.to_str().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid test target")
                })?;
                if target.is_empty()
                    || !target.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    })
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "invalid test target",
                    ));
                }
                let target = target.to_ascii_uppercase().replace(['-', '.'], "_");
                runner(&format!("CARGO_TARGET_{target}_RUNNER"))
            }
            None => None,
        };
        match configured {
            Some(configured) => {
                let configured = configured.to_str().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid test runner")
                })?;
                // Cargo's environment runner is a space-separated program and
                // arguments, not a shell command. Keep the sysroot arguments
                // before the actual guest executable on singleton re-exec too.
                let mut parts = configured.split_ascii_whitespace();
                let program = parts.next().filter(|program| !program.contains('\0'));
                let program = program.ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty test runner")
                })?;
                let mut command = std::process::Command::new(program);
                for argument in parts {
                    if argument.contains('\0') {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "invalid test runner argument",
                        ));
                    }
                    command.arg(argument);
                }
                command.arg(executable);
                Ok(command)
            }
            None => Ok(std::process::Command::new(executable)),
        }
    }

    fn reexec_test_command() -> std::io::Result<std::process::Command> {
        test_command_for(
            &std::env::current_exe()?,
            std::env::var_os("CARGO_BUILD_TARGET").as_deref(),
            |key| std::env::var_os(key),
        )
    }

    #[test]
    fn singleton_reexec_preserves_the_configured_runner_and_child_arguments() {
        use std::ffi::{OsStr, OsString};
        use std::path::Path;
        let executable = Path::new("/fixture/guest-test");
        let native = test_command_for(executable, None, |_| panic!("unexpected lookup")).unwrap();
        assert_eq!(native.get_program(), executable.as_os_str());
        assert_eq!(native.get_args().count(), 0);
        let unconfigured = test_command_for(executable, Some(OsStr::new("native-target")), |key| {
            assert_eq!(key, "CARGO_TARGET_NATIVE_TARGET_RUNNER");
            None
        })
        .unwrap();
        assert_eq!(unconfigured.get_program(), executable.as_os_str());
        let mut emulated = test_command_for(
            executable,
            Some(OsStr::new("arm-unknown-linux-gnueabihf")),
            |key| {
                assert_eq!(key, "CARGO_TARGET_ARM_UNKNOWN_LINUX_GNUEABIHF_RUNNER");
                Some(OsString::from("/fixture/qemu-arm -L /fixture/sysroot"))
            },
        )
        .unwrap();
        emulated.args([
            "--exact",
            "fixture::case",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]);
        assert_eq!(emulated.get_program(), OsStr::new("/fixture/qemu-arm"));
        assert!(emulated.get_args().eq([
            "-L",
            "/fixture/sysroot",
            "/fixture/guest-test",
            "--exact",
            "fixture::case",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]
        .map(OsStr::new)));
    }

    #[test]
    fn singleton_reexec_rejects_invalid_config_without_native_fallback() {
        use std::ffi::{OsStr, OsString};
        use std::os::unix::ffi::OsStringExt;
        use std::path::Path;
        let executable = Path::new("/fixture/guest-test");
        for target in [
            OsString::from(""),
            OsString::from("target/other"),
            OsString::from_vec(vec![255]),
        ] {
            assert!(
                test_command_for(executable, Some(&target), |_| panic!("unexpected lookup"))
                    .is_err()
            );
        }
        for configured in ["", " \t ", "qemu\0bad", "qemu -L bad\0argument"] {
            assert!(
                test_command_for(executable, Some(OsStr::new("arm-linux")), |_| Some(
                    configured.into()
                ))
                .is_err()
            );
        }
        assert!(
            test_command_for(executable, Some(OsStr::new("arm-linux")), |_| Some(
                OsString::from_vec(vec![255])
            ))
            .is_err()
        );
    }

    #[test]
    fn both_actual_singleton_launchers_use_the_same_runner_builder() {
        let source = include_str!("pidfd.rs");
        for (start, end) in [
            (
                "\n    fn retained_case_child(",
                "\n    fn retained_probe_open(",
            ),
            ("\n    fn isolated_fixture(", "\n    fn kernel_fixture("),
        ] {
            let body = source
                .split_once(start)
                .unwrap()
                .1
                .split_once(end)
                .unwrap()
                .0;
            assert_eq!(body.matches("reexec_test_command()").count(), 1);
            assert!(!body.contains("Command::new"));
            assert!(!body.contains("current_exe"));
        }
    }

    fn retained_child_failure(stderr: &[u8]) -> (Option<u32>, &'static str) {
        // Only closed test metadata. Never copy foreign text, argv or the
        // environment into a failed parent assertion. Last location skips
        // deliberately caught earlier panics in the same singleton fixture.
        let text = String::from_utf8_lossy(stderr);
        let location = text.lines().rev().find_map(|line| {
            let tail = line.split_once("src/net/send_recv/pidfd.rs:")?.1;
            let digits = tail.split(|ch: char| !ch.is_ascii_digit()).next()?;
            digits.parse::<u32>().ok()
        });
        let category = if text.contains("fatal runtime error: failed to initiate panic") {
            "unwind_setup"
        } else if text.contains("fatal runtime error: Rust cannot catch foreign exceptions") {
            "foreign_exception"
        } else if text.contains("fatal runtime error: Rust panics must be rethrown") {
            "panic_not_rethrown"
        } else if text.contains("thread panicked while processing panic. aborting.")
            || text.contains("thread panicked while panicking. aborting.")
        {
            "panic_abort_text"
        } else if text.contains("assertion `left == right` failed")
            || text.contains("assertion failed: `(left == right)`")
        {
            "equality"
        } else if text.contains("called `Result::unwrap()` on an `Err`") {
            "unwrap"
        } else if text.contains("assertion failed") {
            "assertion"
        // Diagnostic text indicators only. These neither establish an abort
        // cause nor change the real child status, resource or singleton oracle.
        // Keep every older category's precedence over these additions.
        } else if [
            "free(): double free detected in tcache 2",
            "free(): invalid pointer",
            "munmap_chunk(): invalid pointer",
            "double free or corruption (fasttop)",
            "double free or corruption (out)",
            "double free or corruption (!prev)",
            "malloc(): corrupted top size",
        ]
        .iter()
        .any(|message| text.contains(message))
        {
            "allocator_abort_text"
        } else if text.contains("*** stack smashing detected ***") {
            "stack_smash_text"
        } else if text.contains("qemu: uncaught target signal 6 (Aborted) - core dumped") {
            "qemu_sigabrt_text"
        } else {
            "unknown"
        };
        (location, category)
    }

    const RETAINED_PROGRESS: &str = "RUSTIX_RETAINED_PROGRESS_V1 ";

    fn retained_test_progress(iteration: u8, profile: u8, cut: u8, stage: u8) {
        use std::io::Write;
        // A diagnostic write error cannot replace an assertion or its result.
        // Only the exact singleton calls this, with four one-digit numbers.
        let _ = writeln!(
            std::io::stderr().lock(),
            "{RETAINED_PROGRESS}{iteration} {profile} {cut} {stage}"
        );
    }

    fn retained_child_progress(stderr: &[u8]) -> Option<[u8; 4]> {
        let text = String::from_utf8_lossy(stderr);
        text.lines().rev().take(512).find_map(|line| {
            let fields = line.strip_prefix(RETAINED_PROGRESS)?;
            let mut fields = fields.split(' ');
            let mut values = [0; 4];
            for (index, maximum) in [1, 2, 3, 6].iter().enumerate() {
                let field = fields.next()?;
                if field.len() != 1 || !field.as_bytes()[0].is_ascii_digit() {
                    return None;
                }
                let value = field.as_bytes()[0] - b'0';
                if value > *maximum {
                    return None;
                }
                values[index] = value;
            }
            if fields.next().is_some() {
                return None;
            }
            Some(values)
        })
    }

    const CHILD_DIAGNOSTIC_BYTES: u64 = 1024 * 1024;
    const CHILD_DIAGNOSTIC_STREAM_BYTES: u64 = 768 * 1024;
    const CHILD_DIAGNOSTIC_LINE_BYTES: usize = 4096;
    const CHILD_DIAGNOSTIC_LINES: u64 = 4096;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ChildDiagnosticError {
        Arithmetic,
        ByteLimit,
        LineLimit,
        InvalidUtf8,
        AfterEof,
        Incomplete,
        Singleton,
    }

    fn singleton_summary_data(line: &str) -> bool {
        let Some(tail) =
            line.strip_prefix("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; ")
        else {
            return false;
        };
        let Some((filtered, time)) = tail.split_once(" filtered out; finished in ") else {
            return false;
        };
        let integer = |value: &str| {
            !value.is_empty()
                && value.bytes().all(|b| b.is_ascii_digit())
                && (value == "0" || !value.starts_with('0'))
                && value.parse::<u64>().is_ok()
        };
        let Some(time) = time.strip_suffix('s') else {
            return false;
        };
        let Some((seconds, fraction)) = time.split_once('.') else {
            return false;
        };
        integer(filtered)
            && integer(seconds)
            && fraction.len() == 2
            && fraction.bytes().all(|b| b.is_ascii_digit())
    }

    struct ChildDiagnosticLine {
        bytes: [u8; CHILD_DIAGNOSTIC_LINE_BYTES],
        used: usize,
        consumed: u64,
        lines: u64,
        eof: bool,
    }

    impl ChildDiagnosticLine {
        fn new() -> Self {
            Self {
                bytes: [0; CHILD_DIAGNOSTIC_LINE_BYTES],
                used: 0,
                consumed: 0,
                lines: 0,
                eof: false,
            }
        }

        fn finish_line(
            &mut self,
            case: &str,
            stderr: bool,
        ) -> Result<ChildLineData, ChildDiagnosticError> {
            self.lines = self
                .lines
                .checked_add(1)
                .ok_or(ChildDiagnosticError::Arithmetic)?;
            if self.lines > CHILD_DIAGNOSTIC_LINES {
                return Err(ChildDiagnosticError::LineLimit);
            }
            let line = std::str::from_utf8(&self.bytes[..self.used])
                .map_err(|_| ChildDiagnosticError::InvalidUtf8)?;
            let data = if stderr {
                let (location, category) = retained_child_failure(line.as_bytes());
                ChildLineData {
                    location,
                    category,
                    progress: retained_child_progress(line.as_bytes()),
                    case_line: false,
                    summary: false,
                }
            } else {
                ChildLineData {
                    location: None,
                    category: "unknown",
                    progress: None,
                    case_line: line
                        .strip_prefix("test ")
                        .and_then(|s| s.strip_suffix(" ... ok"))
                        == Some(case),
                    summary: singleton_summary_data(line),
                }
            };
            self.bytes[..self.used].fill(0);
            self.used = 0;
            Ok(data)
        }
    }

    // DATA only; never retain or format a foreign line or panic payload.
    struct ChildLineData {
        location: Option<u32>,
        category: &'static str,
        progress: Option<[u8; 4]>,
        case_line: bool,
        summary: bool,
    }

    struct BoundedChildDiagnostics {
        stdout: ChildDiagnosticLine,
        stderr: ChildDiagnosticLine,
        consumed: u64,
        case: &'static str,
        case_lines: u32,
        summary_lines: u32,
        lines: u64,
        location: Option<u32>,
        category: &'static str,
        progress: Option<[u8; 4]>,
        progress_age: u64,
        refused: Option<ChildDiagnosticError>,
    }

    impl BoundedChildDiagnostics {
        fn new(case: &'static str) -> Self {
            Self {
                stdout: ChildDiagnosticLine::new(),
                stderr: ChildDiagnosticLine::new(),
                consumed: 0,
                case,
                case_lines: 0,
                summary_lines: 0,
                lines: 0,
                location: None,
                category: "unknown",
                progress: None,
                progress_age: 0,
                refused: None,
            }
        }

        fn refuse<T>(&mut self, error: ChildDiagnosticError) -> Result<T, ChildDiagnosticError> {
            if self.refused.is_none() {
                self.refused = Some(error);
            }
            self.stdout.bytes.fill(0);
            self.stderr.bytes.fill(0);
            self.stdout.used = 0;
            self.stderr.used = 0;
            Err(self.refused.unwrap())
        }

        fn observe(
            &mut self,
            data: ChildLineData,
            stderr: bool,
        ) -> Result<(), ChildDiagnosticError> {
            self.lines = self
                .lines
                .checked_add(1)
                .ok_or(ChildDiagnosticError::Arithmetic)?;
            if self.lines > CHILD_DIAGNOSTIC_LINES {
                return Err(ChildDiagnosticError::LineLimit);
            }
            if stderr {
                if data.location.is_some() {
                    self.location = data.location;
                }
                let priorities = [
                    "unwind_setup",
                    "foreign_exception",
                    "panic_not_rethrown",
                    "panic_abort_text",
                    "equality",
                    "unwrap",
                    "assertion",
                    "allocator_abort_text",
                    "stack_smash_text",
                    "qemu_sigabrt_text",
                    "unknown",
                ];
                let current = priorities.iter().position(|v| *v == self.category).unwrap();
                let next = priorities.iter().position(|v| *v == data.category).unwrap();
                if next < current {
                    self.category = data.category;
                }
                self.progress_age = self
                    .progress_age
                    .checked_add(1)
                    .ok_or(ChildDiagnosticError::Arithmetic)?;
                if data.progress.is_some() {
                    self.progress = data.progress;
                    self.progress_age = 0;
                }
            } else {
                self.case_lines = self
                    .case_lines
                    .checked_add(u32::from(data.case_line))
                    .ok_or(ChildDiagnosticError::Arithmetic)?;
                self.summary_lines = self
                    .summary_lines
                    .checked_add(u32::from(data.summary))
                    .ok_or(ChildDiagnosticError::Arithmetic)?;
            }
            Ok(())
        }

        fn feed(&mut self, stderr: bool, bytes: &[u8]) -> Result<(), ChildDiagnosticError> {
            // Count the ENTIRE consumed chunk even after an earlier refusal;
            // unknown/discarded lines never disappear from byte accounting.
            let length = match u64::try_from(bytes.len()) {
                Ok(n) => n,
                Err(_) => return self.refuse(ChildDiagnosticError::Arithmetic),
            };
            self.consumed = match self.consumed.checked_add(length) {
                Some(n) => n,
                None => return self.refuse(ChildDiagnosticError::Arithmetic),
            };
            let stream = if stderr {
                &mut self.stderr
            } else {
                &mut self.stdout
            };
            stream.consumed = match stream.consumed.checked_add(length) {
                Some(n) => n,
                None => return self.refuse(ChildDiagnosticError::Arithmetic),
            };
            if let Some(error) = self.refused {
                return Err(error);
            }
            if stream.eof {
                return self.refuse(ChildDiagnosticError::AfterEof);
            }
            if stream.consumed > CHILD_DIAGNOSTIC_STREAM_BYTES
                || self.consumed > CHILD_DIAGNOSTIC_BYTES
            {
                return self.refuse(ChildDiagnosticError::ByteLimit);
            }
            for byte in bytes {
                let stream = if stderr {
                    &mut self.stderr
                } else {
                    &mut self.stdout
                };
                if *byte == b'\n' {
                    let parsed = stream.finish_line(self.case, stderr);
                    let parsed = match parsed {
                        Ok(data) => data,
                        Err(error) => return self.refuse(error),
                    };
                    if let Err(error) = self.observe(parsed, stderr) {
                        return self.refuse(error);
                    }
                } else {
                    if stream.used == CHILD_DIAGNOSTIC_LINE_BYTES {
                        return self.refuse(ChildDiagnosticError::LineLimit);
                    }
                    stream.bytes[stream.used] = *byte;
                    stream.used += 1;
                }
            }
            Ok(())
        }

        fn eof(&mut self, stderr: bool) -> Result<(), ChildDiagnosticError> {
            if let Some(error) = self.refused {
                return Err(error);
            }
            let stream = if stderr {
                &mut self.stderr
            } else {
                &mut self.stdout
            };
            if stream.eof {
                return self.refuse(ChildDiagnosticError::AfterEof);
            }
            if stream.used != 0 {
                let parsed = stream.finish_line(self.case, stderr);
                let parsed = match parsed {
                    Ok(data) => data,
                    Err(error) => return self.refuse(error),
                };
                if let Err(error) = self.observe(parsed, stderr) {
                    return self.refuse(error);
                }
            }
            if stderr {
                self.stderr.eof = true;
            } else {
                self.stdout.eof = true;
            }
            Ok(())
        }

        fn streams_complete(&mut self) -> Result<(), ChildDiagnosticError> {
            if let Some(error) = self.refused {
                return Err(error);
            }
            if !self.stdout.eof || !self.stderr.eof {
                return self.refuse(ChildDiagnosticError::Incomplete);
            }
            Ok(())
        }

        fn require_singleton_data(&mut self) -> Result<(), ChildDiagnosticError> {
            self.streams_complete()?;
            if self.case_lines != 1 || self.summary_lines != 1 {
                return self.refuse(ChildDiagnosticError::Singleton);
            }
            Ok(())
        }

        fn discard_partial_data(&mut self) {
            self.stdout.bytes.fill(0);
            self.stderr.bytes.fill(0);
            self.stdout.used = 0;
            self.stderr.used = 0;
        }

        fn progress_data(&self) -> Option<[u8; 4]> {
            if self.progress_age < 512 {
                self.progress
            } else {
                None
            }
        }
    }

    #[test]
    fn bounded_child_diagnostics_keep_exact_oracles_without_foreign_text() {
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.feed(false,b"foreign text\ntest fixture::case ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n").unwrap();
        d.feed(
            true,
            b"private fixture description\nsrc/net/send_recv/pidfd.rs:7:2\n",
        )
        .unwrap();
        d.feed(true, format!("{RETAINED_PROGRESS}0 1 2 3\n").as_bytes())
            .unwrap();
        d.feed(
            true,
            b"assertion failed\nfatal runtime error: failed to initiate panic\n",
        )
        .unwrap();
        d.eof(false).unwrap();
        d.eof(true).unwrap();
        d.streams_complete().unwrap();
        assert_eq!(d.case_lines, 1);
        assert_eq!(d.summary_lines, 1);
        assert_eq!(d.location, Some(7));
        assert_eq!(d.category, "unwind_setup");
        assert_eq!(d.progress_data(), Some([0, 1, 2, 3]));
        assert_eq!(d.stdout.used, 0);
        assert_eq!(d.stderr.used, 0);
        assert!(d
            .stdout
            .bytes
            .iter()
            .chain(d.stderr.bytes.iter())
            .all(|b| *b == 0));
    }

    #[test]
    fn bounded_child_diagnostics_never_repair_overflow_or_hide_consumed_bytes() {
        for stderr in [false, true] {
            let mut d = BoundedChildDiagnostics::new("fixture::case");
            d.feed(stderr, &[b'x'; CHILD_DIAGNOSTIC_LINE_BYTES])
                .unwrap();
            assert_eq!(d.feed(stderr, b"x"), Err(ChildDiagnosticError::LineLimit));
            let before = d.consumed;
            assert_eq!(
                d.feed(stderr, b"discarded\n"),
                Err(ChildDiagnosticError::LineLimit)
            );
            assert_eq!(d.consumed, before + 10);
            assert_eq!(d.streams_complete(), Err(ChildDiagnosticError::LineLimit));
            assert!(d
                .stdout
                .bytes
                .iter()
                .chain(d.stderr.bytes.iter())
                .all(|b| *b == 0));
        }
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.consumed = CHILD_DIAGNOSTIC_BYTES;
        assert_eq!(d.feed(false, b"x"), Err(ChildDiagnosticError::ByteLimit));
        assert_eq!(d.consumed, CHILD_DIAGNOSTIC_BYTES + 1);
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.stderr.consumed = CHILD_DIAGNOSTIC_STREAM_BYTES;
        assert_eq!(d.feed(true, b"x"), Err(ChildDiagnosticError::ByteLimit));
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.consumed = u64::MAX;
        assert_eq!(d.feed(false, b"x"), Err(ChildDiagnosticError::Arithmetic));
    }

    #[test]
    fn bounded_child_diagnostics_require_complete_utf8_and_both_eofs() {
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.feed(false, &[0xc3]).unwrap();
        d.feed(false, &[0xa9, b'\n']).unwrap();
        d.eof(false).unwrap();
        assert_eq!(d.streams_complete(), Err(ChildDiagnosticError::Incomplete));
        assert_eq!(d.eof(true), Err(ChildDiagnosticError::Incomplete));
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.feed(true, &[0xc3]).unwrap();
        assert_eq!(d.eof(true), Err(ChildDiagnosticError::InvalidUtf8));
        assert_eq!(
            d.feed(false, b"test fixture::case ... ok\n"),
            Err(ChildDiagnosticError::InvalidUtf8)
        );
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.eof(false).unwrap();
        assert_eq!(d.feed(false, b"x"), Err(ChildDiagnosticError::AfterEof));
    }

    #[test]
    fn bounded_child_diagnostics_keep_duplicates_and_old_progress_window_visible() {
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        for _ in 0..2 {
            d.feed(false, b"test fixture::case ... ok\n").unwrap();
        }
        assert_eq!(d.case_lines, 2);
        d.feed(true, format!("{RETAINED_PROGRESS}1 2 3 6\n").as_bytes())
            .unwrap();
        for _ in 0..511 {
            d.feed(true, b"unknown\n").unwrap();
        }
        assert_eq!(d.progress_data(), Some([1, 2, 3, 6]));
        d.feed(true, b"unknown\n").unwrap();
        assert_eq!(d.progress_data(), None);
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.stdout.lines = CHILD_DIAGNOSTIC_LINES;
        assert_eq!(d.feed(false, b"\n"), Err(ChildDiagnosticError::LineLimit));
    }

    #[test]
    fn bounded_child_diagnostics_accept_exact_byte_and_line_limits_then_refuse_extra() {
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        let mut chunk = [b'x'; 1024];
        chunk[1023] = b'\n';
        for _ in 0..512 {
            d.feed(false, &chunk).unwrap();
            d.feed(true, &chunk).unwrap();
        }
        assert_eq!(d.consumed, CHILD_DIAGNOSTIC_BYTES);
        assert_eq!(d.feed(false, b"x"), Err(ChildDiagnosticError::ByteLimit));
        assert_eq!(d.streams_complete(), Err(ChildDiagnosticError::ByteLimit));
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        for _ in 0..768 {
            d.feed(true, &chunk).unwrap();
        }
        assert_eq!(d.stderr.consumed, CHILD_DIAGNOSTIC_STREAM_BYTES);
        d.eof(false).unwrap();
        d.eof(true).unwrap();
        d.streams_complete().unwrap();
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        for _ in 0..CHILD_DIAGNOSTIC_LINES {
            d.feed(false, b"\n").unwrap();
        }
        d.eof(false).unwrap();
        d.eof(true).unwrap();
        d.streams_complete().unwrap();
    }

    #[test]
    fn bounded_child_diagnostics_refuse_each_checked_counter_and_incomplete_oracle() {
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.stderr.consumed = u64::MAX;
        assert_eq!(d.feed(true, b"x"), Err(ChildDiagnosticError::Arithmetic));
        assert_eq!(d.consumed, 1);
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.case_lines = u32::MAX;
        assert_eq!(
            d.feed(false, b"test fixture::case ... ok\n"),
            Err(ChildDiagnosticError::Arithmetic)
        );
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.progress_age = u64::MAX;
        assert_eq!(
            d.feed(true, b"unknown\n"),
            Err(ChildDiagnosticError::Arithmetic)
        );
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.feed(
            false,
            b"test fixture::other ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n",
        )
        .unwrap();
        d.eof(false).unwrap();
        d.eof(true).unwrap();
        d.streams_complete().unwrap();
        assert_eq!(d.case_lines, 0);
        assert_eq!(d.summary_lines, 1);
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.feed(false, b"test fixture::case ... ok").unwrap();
        d.eof(false).unwrap();
        d.eof(true).unwrap();
        d.streams_complete().unwrap();
        assert_eq!(d.case_lines, 1);
        assert_eq!(d.summary_lines, 0);
    }

    #[test]
    fn bounded_child_diagnostics_require_one_complete_exact_summary_and_case() {
        const SUMMARY:&str="test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 7 filtered out; finished in 0.00s";
        assert!(singleton_summary_data(SUMMARY));
        for bad in [
            SUMMARY.replacen("1 passed", "11 passed", 1),
            format!("foreign {SUMMARY}"),
            format!("{SUMMARY} suffix"),
            SUMMARY.replacen("0.00s", "0.00s extra", 1),
            SUMMARY.replacen("7 filtered", "07 filtered", 1),
            SUMMARY.replacen("0.00s", "NaN", 1),
        ] {
            assert!(!singleton_summary_data(&bad));
        }
        for cut in 0..5 {
            let mut d = BoundedChildDiagnostics::new("fixture::case");
            d.feed(false, b"test fixture::case ... ok\n").unwrap();
            let summary = if cut == 0 {
                SUMMARY.replacen("1 passed", "11 passed", 1)
            } else if cut == 1 {
                format!("foreign {SUMMARY}")
            } else if cut == 2 {
                format!("{SUMMARY} suffix")
            } else {
                SUMMARY.to_owned()
            };
            d.feed(false, format!("{summary}\n").as_bytes()).unwrap();
            if cut == 3 {
                d.feed(false, format!("{SUMMARY}\n").as_bytes()).unwrap();
            }
            d.eof(false).unwrap();
            d.eof(true).unwrap();
            if cut == 4 {
                d.require_singleton_data().unwrap();
            } else {
                assert_eq!(
                    d.require_singleton_data(),
                    Err(ChildDiagnosticError::Singleton)
                );
            }
        }
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        for _ in 0..CHILD_DIAGNOSTIC_LINES / 2 {
            d.feed(false, b"\n").unwrap();
            d.feed(true, b"\n").unwrap();
        }
        assert_eq!(d.lines, CHILD_DIAGNOSTIC_LINES);
        assert_eq!(d.feed(false, b"\n"), Err(ChildDiagnosticError::LineLimit));
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.lines = u64::MAX;
        assert_eq!(d.feed(false, b"\n"), Err(ChildDiagnosticError::Arithmetic));
    }

    #[test]
    fn bounded_child_final_oracle_refuses_missing_wrong_and_duplicate_case_or_summary() {
        const SUMMARY:&[u8]=b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 7 filtered out; finished in 0.00s\n";
        for cases in [
            &b""[..],
            &b"test fixture::wrong ... ok\n"[..],
            &b"test fixture::case ... ok\ntest fixture::case ... ok\n"[..],
        ] {
            let mut d = BoundedChildDiagnostics::new("fixture::case");
            d.feed(false, cases).unwrap();
            d.feed(false, SUMMARY).unwrap();
            d.eof(false).unwrap();
            d.eof(true).unwrap();
            assert_eq!(d.summary_lines, 1);
            assert_eq!(
                d.require_singleton_data(),
                Err(ChildDiagnosticError::Singleton)
            );
            assert_eq!(d.streams_complete(), Err(ChildDiagnosticError::Singleton));
        }
        let mut d = BoundedChildDiagnostics::new("fixture::case");
        d.feed(false, b"test fixture::case ... ok\n").unwrap();
        d.eof(false).unwrap();
        d.eof(true).unwrap();
        assert_eq!(d.case_lines, 1);
        assert_eq!(
            d.require_singleton_data(),
            Err(ChildDiagnosticError::Singleton)
        );
        assert_eq!(
            d.require_singleton_data(),
            Err(ChildDiagnosticError::Singleton)
        );
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ChildHarnessFailure {
        InvalidWindow,
        Ledger,
        Spent,
        Spawn,
        MissingPipe,
        PipeProfile,
        Read,
        Wait,
        ChildStatus,
        Diagnostics(ChildDiagnosticError),
        Deadline,
    }

    struct DiagnosticChildLifecycle {
        child: std::sync::Mutex<Option<std::process::Child>>,
        start: std::time::Instant,
        window: std::time::Duration,
        dropped: std::sync::atomic::AtomicBool,
        failed: std::sync::atomic::AtomicBool,
        reaped: std::sync::atomic::AtomicBool,
        launched: std::sync::atomic::AtomicBool,
        quarantined: std::sync::atomic::AtomicBool,
    }

    const CHILD_LEDGER_ENTRIES: usize = 128;
    static ABANDONED_DIAGNOSTIC_CHILDREN: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);
    const EMPTY_CHILD_LEDGER_ENTRY: std::sync::Mutex<
        Option<std::sync::Arc<DiagnosticChildLifecycle>>,
    > = std::sync::Mutex::new(None);
    static CHILD_LEDGER: [std::sync::Mutex<Option<std::sync::Arc<DiagnosticChildLifecycle>>>;
        CHILD_LEDGER_ENTRIES] = [EMPTY_CHILD_LEDGER_ENTRY; CHILD_LEDGER_ENTRIES];

    fn reap_dropped_diagnostic_children() -> Result<usize, ChildHarnessFailure> {
        use std::sync::atomic::Ordering::SeqCst;
        let mut unresolved = 0;
        for entry in &CHILD_LEDGER {
            let mut entry = match entry.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::WouldBlock) => {
                    unresolved += 1;
                    continue;
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(ChildHarnessFailure::Ledger)
                }
            };
            let Some(slot) = entry.as_ref() else {
                continue;
            };
            if !slot.dropped.load(SeqCst) {
                unresolved += 1;
                continue;
            }
            let removable = {
                let mut child = match slot.child.try_lock() {
                    Ok(guard) => guard,
                    Err(std::sync::TryLockError::WouldBlock) => {
                        unresolved += 1;
                        continue;
                    }
                    Err(std::sync::TryLockError::Poisoned(error)) => {
                        slot.failed.store(true, SeqCst);
                        error.into_inner()
                    }
                };
                if let Some(live) = child.as_mut() {
                    if slot.start.elapsed() >= slot.window {
                        slot.failed.store(true, SeqCst);
                    }
                    // Only terminal observation/reap. No signal, new work or
                    // renewed deadline exists after the original expiry.
                    match live.try_wait() {
                        Ok(Some(_)) => {
                            drop(child.take());
                            slot.reaped.store(true, SeqCst);
                            true
                        }
                        Ok(None) => false,
                        Err(_) => {
                            slot.failed.store(true, SeqCst);
                            false
                        }
                    }
                } else {
                    true
                }
            };
            if removable {
                if slot.quarantined.swap(false, SeqCst) {
                    ABANDONED_DIAGNOSTIC_CHILDREN.fetch_sub(1, SeqCst);
                }
                drop(entry.take());
            } else {
                unresolved += 1;
            }
        }
        Ok(unresolved)
    }

    fn reserve_diagnostic_child(
        start: std::time::Instant,
        window: std::time::Duration,
    ) -> Result<std::sync::Arc<DiagnosticChildLifecycle>, ChildHarnessFailure> {
        reap_dropped_diagnostic_children()?;
        // Allocate BEFORE spawn. Every actual Child is then born directly in
        // its reserved root; Drop never allocates or acquires a ledger lock.
        let slot = std::sync::Arc::new(DiagnosticChildLifecycle {
            child: std::sync::Mutex::new(None),
            start,
            window,
            dropped: std::sync::atomic::AtomicBool::new(false),
            failed: std::sync::atomic::AtomicBool::new(false),
            reaped: std::sync::atomic::AtomicBool::new(false),
            launched: std::sync::atomic::AtomicBool::new(false),
            quarantined: std::sync::atomic::AtomicBool::new(false),
        });
        for entry in &CHILD_LEDGER {
            let mut entry = match entry.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::WouldBlock) => continue,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(ChildHarnessFailure::Ledger)
                }
            };
            if entry.is_none() {
                *entry = Some(std::sync::Arc::clone(&slot));
                return Ok(slot);
            }
        }
        Err(ChildHarnessFailure::Ledger)
    }

    struct CollectedRetainedChild {
        lifecycle: Option<std::sync::Arc<DiagnosticChildLifecycle>>,
        spawn_attempted: bool,
        stdout: Option<std::fs::File>,
        stderr: Option<std::fs::File>,
        stdout_done: bool,
        stderr_done: bool,
        status: Option<std::process::ExitStatus>,
        child_id: Option<u32>,
        diagnostics: BoundedChildDiagnostics,
        failure: Option<ChildHarnessFailure>,
        termination_requested: bool,
        termination_failed: bool,
        elapsed: std::time::Duration,
    }

    impl CollectedRetainedChild {
        fn fail(&mut self, reason: ChildHarnessFailure) {
            self.diagnostics.discard_partial_data();
            if let Some(slot) = &self.lifecycle {
                slot.failed.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if self.failure.is_none() {
                self.failure = Some(reason);
            }
        }

        fn child_unresolved_data(&self) -> bool {
            let Some(slot) = &self.lifecycle else {
                return false;
            };
            match slot.child.try_lock() {
                Ok(child) => child.is_some(),
                Err(_) => true,
            }
        }

        fn require_abandoned_root_drain(&mut self) -> Result<(), ChildHarnessFailure> {
            let slot = match self.lifecycle.as_ref() {
                Some(slot) => std::sync::Arc::clone(slot),
                None => {
                    self.fail(ChildHarnessFailure::Ledger);
                    return Err(self.failure.unwrap());
                }
            };
            loop {
                if let Err(error) = reap_dropped_diagnostic_children() {
                    self.fail(error);
                    return Err(self.failure.unwrap());
                }
                self.elapsed = slot.start.elapsed();
                if self.elapsed >= slot.window {
                    self.fail(ChildHarnessFailure::Deadline);
                    return Err(self.failure.unwrap());
                }
                // Other active captures still own their roots and must meet
                // this SAME rule before their own success. Abandoned ones
                // cannot be ignored, even when this local child is resolved.
                if ABANDONED_DIAGNOSTIC_CHILDREN.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }

        fn require_unsupported_disposition(&mut self) -> Result<(), ChildHarnessFailure> {
            if let Some(reason) = self.failure {
                return Err(reason);
            }
            if self.status.as_ref().and_then(|status| status.code())
                != Some(UNSUPPORTED_FIXTURE_EXIT)
            {
                self.fail(ChildHarnessFailure::ChildStatus);
                return Err(self.failure.unwrap());
            }
            if self.child_unresolved_data()
                || !self.stdout_done
                || !self.stderr_done
                || self.lifecycle.as_ref().map_or(true, |slot| {
                    slot.failed.load(std::sync::atomic::Ordering::SeqCst)
                })
            {
                self.fail(ChildHarnessFailure::Ledger);
                return Err(self.failure.unwrap());
            }
            self.require_abandoned_root_drain()
        }

        fn require_fixture_disposition(&mut self) -> Result<(), ChildHarnessFailure> {
            if let Some(reason) = self.failure {
                return Err(reason);
            }
            if self.child_unresolved_data() || !self.stdout_done || !self.stderr_done {
                self.fail(ChildHarnessFailure::Deadline);
                return Err(self.failure.unwrap());
            }
            if self.lifecycle.as_ref().map_or(false, |slot| {
                slot.failed.load(std::sync::atomic::Ordering::SeqCst)
            }) {
                self.fail(ChildHarnessFailure::Ledger);
                return Err(self.failure.unwrap());
            }
            // Child success and the singleton oracle remain separate from
            // stream/ownership completion; a later reap cannot repair either.
            if !self
                .status
                .as_ref()
                .map_or(false, |status| status.success())
            {
                self.fail(ChildHarnessFailure::ChildStatus);
                return Err(self.failure.unwrap());
            }
            if let Err(error) = self.diagnostics.require_singleton_data() {
                self.fail(ChildHarnessFailure::Diagnostics(error));
                return Err(self.failure.unwrap());
            }
            self.require_abandoned_root_drain()?;
            if self
                .lifecycle
                .as_ref()
                .unwrap()
                .failed
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                self.fail(ChildHarnessFailure::Ledger);
                return Err(self.failure.unwrap());
            }
            Ok(())
        }

        fn read_stdout_once(&mut self) {
            if self.stdout_done {
                return;
            }
            let mut bytes = [0; 4096];
            let read = std::io::Read::read(self.stdout.as_mut().unwrap(), &mut bytes);
            match read {
                Ok(0) => {
                    self.stdout_done = true;
                    if let Err(e) = self.diagnostics.eof(false) {
                        self.fail(ChildHarnessFailure::Diagnostics(e));
                    }
                }
                Ok(n) => {
                    if let Err(e) = self.diagnostics.feed(false, &bytes[..n]) {
                        self.fail(ChildHarnessFailure::Diagnostics(e));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                Err(_) => self.fail(ChildHarnessFailure::Read),
            }
        }

        fn read_stderr_once(&mut self) {
            if self.stderr_done {
                return;
            }
            let mut bytes = [0; 4096];
            let read = std::io::Read::read(self.stderr.as_mut().unwrap(), &mut bytes);
            match read {
                Ok(0) => {
                    self.stderr_done = true;
                    if let Err(e) = self.diagnostics.eof(true) {
                        self.fail(ChildHarnessFailure::Diagnostics(e));
                    }
                }
                Ok(n) => {
                    if let Err(e) = self.diagnostics.feed(true, &bytes[..n]) {
                        self.fail(ChildHarnessFailure::Diagnostics(e));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                Err(_) => self.fail(ChildHarnessFailure::Read),
            }
        }
    }

    impl Drop for CollectedRetainedChild {
        fn drop(&mut self) {
            self.diagnostics.discard_partial_data();
            drop(self.stdout.take());
            drop(self.stderr.take());
            if let Some(slot) = &self.lifecycle {
                // The SAME actual Child is already rooted in the fixed ledger.
                // No allocation, blocking lock, wait, signal or PID lookup here.
                if !slot.reaped.load(std::sync::atomic::Ordering::SeqCst) {
                    slot.failed.store(true, std::sync::atomic::Ordering::SeqCst);
                    if slot.launched.load(std::sync::atomic::Ordering::SeqCst)
                        && !slot
                            .quarantined
                            .swap(true, std::sync::atomic::Ordering::SeqCst)
                    {
                        ABANDONED_DIAGNOSTIC_CHILDREN
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                slot.dropped
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    fn spawn_in_diagnostic_root(
        owned: &mut CollectedRetainedChild,
        command: &mut std::process::Command,
        start: std::time::Instant,
        window: std::time::Duration,
        stop: std::time::Duration,
    ) -> Result<(), ChildHarnessFailure> {
        let requested = (|| {
            if std::mem::replace(&mut owned.spawn_attempted, true)
                || owned.lifecycle.is_some()
                || owned.child_id.is_some()
                || owned.failure.is_some()
            {
                return Err(ChildHarnessFailure::Spent);
            }

            let slot = reserve_diagnostic_child(start, window)?;
            owned.lifecycle = Some(std::sync::Arc::clone(&slot));
            if start.elapsed() >= stop {
                return Err(ChildHarnessFailure::InvalidWindow);
            }
            // The SAME actual Child is born directly in the reserved root.
            let mut child = slot
                .child
                .try_lock()
                .map_err(|_| ChildHarnessFailure::Ledger)?;
            *child = Some(command.spawn().map_err(|_| ChildHarnessFailure::Spawn)?);
            slot.launched
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let child = child.as_mut().unwrap();
            owned.child_id = Some(child.id());
            if owned.stdout.is_none() {
                owned.stdout = child
                    .stdout
                    .take()
                    .map(|pipe| std::fs::File::from(std::os::unix::io::OwnedFd::from(pipe)));
            }
            if owned.stderr.is_none() {
                owned.stderr = child
                    .stderr
                    .take()
                    .map(|pipe| std::fs::File::from(std::os::unix::io::OwnedFd::from(pipe)));
            }
            Ok(())
        })();
        if let Err(error) = requested {
            owned.fail(error);
        }
        requested
    }

    fn collect_retained_child(
        mut command: std::process::Command,
        case: &'static str,
        window: std::time::Duration,
    ) -> CollectedRetainedChild {
        // This is ONE test-diagnostic lifetime, not a native acquisition or
        // permission. Cleanup is inside this same start/window too.
        let start = std::time::Instant::now();
        let grace = std::cmp::min(window / 4, std::time::Duration::from_secs(2));
        let stop = window.saturating_sub(grace);
        let mut owned = CollectedRetainedChild {
            lifecycle: None,
            spawn_attempted: false,
            stdout: None,
            stderr: None,
            stdout_done: false,
            stderr_done: false,
            status: None,
            child_id: None,
            diagnostics: BoundedChildDiagnostics::new(case),
            failure: None,
            termination_requested: false,
            termination_failed: false,
            elapsed: std::time::Duration::ZERO,
        };
        // Reject invalid/exhausted windows before ANY spawn. A late blocking
        // spawn/setup can still leave an unresolved child; that state cannot
        // become completion and needs the separate retained-owner handoff.
        if window < std::time::Duration::from_millis(100) || start.elapsed() >= stop {
            owned.fail(ChildHarnessFailure::InvalidWindow);
            owned.elapsed = start.elapsed();
            return owned;
        }
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Err(error) = spawn_in_diagnostic_root(&mut owned, &mut command, start, window, stop)
        {
            owned.fail(error);
            owned.elapsed = start.elapsed();
            return owned;
        }
        drop(command);
        supervise_retained_child(owned)
    }

    fn supervise_retained_child(mut owned: CollectedRetainedChild) -> CollectedRetainedChild {
        let slot = match owned.lifecycle.as_ref() {
            Some(slot) => std::sync::Arc::clone(slot),
            None => {
                owned.fail(ChildHarnessFailure::Ledger);
                return owned;
            }
        };
        let start = slot.start;
        let window = slot.window;
        let stop =
            window.saturating_sub(std::cmp::min(window / 4, std::time::Duration::from_secs(2)));
        let profiles = match (&owned.stdout, &owned.stderr) {
            (Some(stdout), Some(stderr)) => {
                let first = crate::fs::fcntl_getfl(stdout).and_then(|flags| {
                    crate::fs::fcntl_setfl(stdout, flags | crate::fs::OFlags::NONBLOCK)
                });
                let second = crate::fs::fcntl_getfl(stderr).and_then(|flags| {
                    crate::fs::fcntl_setfl(stderr, flags | crate::fs::OFlags::NONBLOCK)
                });
                first.is_ok() && second.is_ok()
            }
            _ => {
                owned.fail(ChildHarnessFailure::MissingPipe);
                false
            }
        };
        if !profiles && owned.failure.is_none() {
            owned.fail(ChildHarnessFailure::PipeProfile);
        }
        loop {
            let elapsed = start.elapsed();
            if elapsed >= stop {
                owned.fail(ChildHarnessFailure::Deadline);
            }
            if elapsed >= window {
                break;
            }
            // Reaping the original direct child does not establish stream EOF.
            // A descendant/inherited writer cannot keep this loop past cap.
            if owned.status.is_none() {
                let mut child = match slot.child.try_lock() {
                    Ok(child) => child,
                    Err(_) => {
                        owned.fail(ChildHarnessFailure::Wait);
                        if start.elapsed() < window {
                            std::thread::yield_now();
                        }
                        continue;
                    }
                };
                let child_ref = child.as_mut().unwrap();
                let alive = match child_ref.try_wait() {
                    Ok(Some(status)) => {
                        owned.status = Some(status);
                        false
                    }
                    Ok(None) => true,
                    Err(_) => {
                        owned.fail(ChildHarnessFailure::Wait);
                        false
                    }
                };
                if owned.failure.is_some()
                    && alive
                    && !owned.termination_requested
                    && start.elapsed() < window
                {
                    owned.termination_requested = true;
                    if child_ref.kill().is_err() {
                        owned.termination_failed = true;
                    }
                }
                if owned.status.is_some() {
                    drop(child.take());
                    slot.reaped.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
            // At most ONE fixed chunk per stream before the next clock check:
            // an always-ready stdout cannot starve stderr, status or deadline.
            if profiles {
                if start.elapsed() < window {
                    owned.read_stdout_once();
                }
                if start.elapsed() < window {
                    owned.read_stderr_once();
                }
            }
            if owned.status.is_some() && (!profiles || (owned.stdout_done && owned.stderr_done)) {
                break;
            }
            if start.elapsed() < window {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        if owned.status.is_none() || !owned.stdout_done || !owned.stderr_done {
            owned.fail(ChildHarnessFailure::Deadline);
        }
        if owned.failure.is_none() {
            let complete = if owned
                .status
                .as_ref()
                .map_or(false, |status| status.success())
            {
                owned.diagnostics.require_singleton_data()
            } else {
                owned.diagnostics.streams_complete()
            };
            if let Err(error) = complete {
                owned.fail(ChildHarnessFailure::Diagnostics(error));
            }
        }
        // Close readers even if a descendant holds a writer. No reader thread
        // is detached or left waiting for EOF. Preserve an unresolved direct
        // Child object in the returned failure; it can NEVER report completion.
        owned.diagnostics.discard_partial_data();
        drop(owned.stdout.take());
        drop(owned.stderr.take());
        owned.elapsed = start.elapsed();
        if owned.elapsed >= window {
            owned.fail(ChildHarnessFailure::Deadline);
        }
        owned
    }

    #[test]
    fn bounded_supervisor_rejects_invalid_windows_before_creating_a_child() {
        for window in [
            std::time::Duration::ZERO,
            std::time::Duration::from_nanos(1),
        ] {
            let owned = collect_retained_child(
                diagnostic_child_command(DIAGNOSTIC_PARK_CHILD),
                DIAGNOSTIC_PARK_CHILD,
                window,
            );
            assert_eq!(owned.failure, Some(ChildHarnessFailure::InvalidWindow));
            assert!(
                !owned.child_unresolved_data()
                    && owned.child_id.is_none()
                    && owned.status.is_none()
            );
            assert!(!owned.termination_requested);
        }
    }

    #[test]
    fn bounded_supervisor_every_harness_refusal_discards_partial_raw_lines() {
        for failure in [
            ChildHarnessFailure::Deadline,
            ChildHarnessFailure::Read,
            ChildHarnessFailure::Wait,
            ChildHarnessFailure::PipeProfile,
        ] {
            let mut owned = collect_retained_child(
                diagnostic_child_command(DIAGNOSTIC_PARK_CHILD),
                DIAGNOSTIC_PARK_CHILD,
                std::time::Duration::ZERO,
            );
            owned.failure = None;
            owned
                .diagnostics
                .feed(false, b"private partial stdout")
                .unwrap();
            owned
                .diagnostics
                .feed(true, b"private partial stderr")
                .unwrap();
            let consumed = owned.diagnostics.consumed;
            owned.fail(failure);
            assert_eq!(owned.failure, Some(failure));
            assert_eq!(owned.diagnostics.stdout.used, 0);
            assert_eq!(owned.diagnostics.stderr.used, 0);
            assert!(owned
                .diagnostics
                .stdout
                .bytes
                .iter()
                .chain(owned.diagnostics.stderr.bytes.iter())
                .all(|b| *b == 0));
            assert_eq!(owned.diagnostics.consumed, consumed);
            owned.fail(ChildHarnessFailure::Read);
            assert_eq!(owned.failure, Some(failure));
        }
    }

    const DIAGNOSTIC_STDIN_CHILD: &str =
        "net::send_recv::pidfd::tests::bounded_diagnostic_stdin_child";
    const DIAGNOSTIC_LEDGER_CHILD: &str =
        "net::send_recv::pidfd::tests::bounded_diagnostic_ledger_child";

    fn diagnostic_root_contains(slot: &std::sync::Arc<DiagnosticChildLifecycle>) -> bool {
        CHILD_LEDGER.iter().any(|entry| {
            entry.try_lock().map_or(true, |entry| {
                // Contended/poisoned inspection is UNKNOWN, never absence.
                entry
                    .as_ref()
                    .map_or(false, |held| std::sync::Arc::ptr_eq(held, slot))
            })
        })
    }

    #[test]
    #[ignore = "private EOF-controlled lifecycle child"]
    fn bounded_diagnostic_stdin_child() {
        use std::io::Read;
        assert_eq!(std::io::stdin().read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn bounded_supervisor_drop_and_unwind_retain_the_same_child_until_actual_terminal_reap() {
        use std::sync::atomic::Ordering::SeqCst;
        for unwind in [false, true] {
            let start = std::time::Instant::now();
            let window = std::time::Duration::from_secs(10);
            let mut owned = collect_retained_child(
                diagnostic_child_command(DIAGNOSTIC_STDIN_CHILD),
                DIAGNOSTIC_STDIN_CHILD,
                std::time::Duration::ZERO,
            );
            owned.failure = None;
            let mut command = diagnostic_child_command(DIAGNOSTIC_STDIN_CHILD);
            command
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            spawn_in_diagnostic_root(&mut owned, &mut command, start, window, window).unwrap();
            let slot = std::sync::Arc::clone(owned.lifecycle.as_ref().unwrap());
            assert!(diagnostic_root_contains(&slot));
            let original_start = slot.start;
            let original_window = slot.window;
            let first_child = owned.child_id;
            let mut replacement = diagnostic_child_command(DIAGNOSTIC_PARK_CHILD);
            assert_eq!(
                spawn_in_diagnostic_root(&mut owned, &mut replacement, start, window, window),
                Err(ChildHarnessFailure::Spent)
            );
            assert_eq!(owned.failure, Some(ChildHarnessFailure::Spent));
            assert_eq!(owned.child_id, first_child);
            assert!(std::sync::Arc::ptr_eq(
                owned.lifecycle.as_ref().unwrap(),
                &slot
            ));
            if unwind {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let _owned = owned;
                    std::panic::panic_any(73_u8);
                }));
                assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
            } else {
                drop(owned);
            }
            assert!(slot.dropped.load(SeqCst) && slot.failed.load(SeqCst));
            assert!(diagnostic_root_contains(&slot));
            assert_eq!(slot.start, original_start);
            assert_eq!(slot.window, original_window);
            // Only now release the actual retained child's EOF gate. A later
            // terminal reap must not repair this attempt's latched failure.
            {
                let mut child = slot.child.lock().unwrap();
                assert!(child.is_some());
                drop(child.as_mut().unwrap().stdin.take());
            }
            while diagnostic_root_contains(&slot) && start.elapsed() < window {
                reap_dropped_diagnostic_children().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert!(!diagnostic_root_contains(&slot));
            assert!(slot.reaped.load(SeqCst));
            assert!(slot.failed.load(SeqCst));
        }
    }

    #[test]
    #[ignore = "private isolated bounded-ledger refusal child"]
    fn bounded_diagnostic_ledger_child() {
        use std::sync::atomic::Ordering::SeqCst;
        let start = std::time::Instant::now();
        let window = std::time::Duration::from_secs(10);
        let mut reserved = Vec::new();
        for _ in 0..CHILD_LEDGER_ENTRIES {
            reserved.push(reserve_diagnostic_child(start, window).unwrap());
        }
        let owned = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_PARK_CHILD),
            DIAGNOSTIC_PARK_CHILD,
            window,
        );
        assert_eq!(owned.failure, Some(ChildHarnessFailure::Ledger));
        assert!(owned.child_id.is_none());
        drop(owned);
        for slot in reserved {
            slot.failed.store(true, SeqCst);
            slot.dropped.store(true, SeqCst);
        }
        assert_eq!(reap_dropped_diagnostic_children().unwrap(), 0);
        {
            let probe = reserve_diagnostic_child(start, window).unwrap();
            let guards = CHILD_LEDGER
                .iter()
                .map(|entry| entry.lock().unwrap())
                .collect::<Vec<_>>();
            assert!(diagnostic_root_contains(&probe));
            let owned = collect_retained_child(
                diagnostic_child_command(DIAGNOSTIC_PARK_CHILD),
                DIAGNOSTIC_PARK_CHILD,
                window,
            );
            assert_eq!(owned.failure, Some(ChildHarnessFailure::Ledger));
            assert!(owned.child_id.is_none());
            drop(owned);
            drop(guards);
            probe.dropped.store(true, SeqCst);
            assert_eq!(reap_dropped_diagnostic_children().unwrap(), 0);
        }
        // A different successful child cannot hide an abandoned live root.
        // Keep the actual child blocked on its retained stdin, not a PID or
        // synthetic ledger row. Only the explicit EOF below releases it.
        let abandoned_start = std::time::Instant::now();
        let mut abandoned = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_STDIN_CHILD),
            DIAGNOSTIC_STDIN_CHILD,
            std::time::Duration::ZERO,
        );
        abandoned.failure = None;
        let mut command = diagnostic_child_command(DIAGNOSTIC_STDIN_CHILD);
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        spawn_in_diagnostic_root(
            &mut abandoned,
            &mut command,
            abandoned_start,
            window,
            window,
        )
        .unwrap();
        let root = std::sync::Arc::clone(abandoned.lifecycle.as_ref().unwrap());
        drop(command);
        drop(abandoned);
        assert!(root.quarantined.load(SeqCst));
        assert_eq!(ABANDONED_DIAGNOSTIC_CHILDREN.load(SeqCst), 1);
        let mut separate = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_QUIET_CHILD),
            DIAGNOSTIC_QUIET_CHILD,
            std::time::Duration::from_secs(1),
        );
        assert_eq!(separate.failure, None);
        assert!(separate.status.unwrap().success());
        assert_eq!(
            separate.require_fixture_disposition(),
            Err(ChildHarnessFailure::Deadline)
        );
        assert!(root.quarantined.load(SeqCst));
        {
            let mut child = root.child.lock().unwrap();
            drop(child.as_mut().unwrap().stdin.take());
        }
        while diagnostic_root_contains(&root) && abandoned_start.elapsed() < window {
            reap_dropped_diagnostic_children().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(!diagnostic_root_contains(&root));
        assert!(root.reaped.load(SeqCst) && root.failed.load(SeqCst));
        assert_eq!(ABANDONED_DIAGNOSTIC_CHILDREN.load(SeqCst), 0);
        // Neither the original abandoned attempt nor the separate expired
        // attempt becomes success when cleanup finally finishes.
        assert_eq!(
            separate.require_fixture_disposition(),
            Err(ChildHarnessFailure::Deadline)
        );
        let result = std::panic::catch_unwind(|| {
            let _guard = CHILD_LEDGER[0].lock().unwrap();
            std::panic::panic_any(73_u8);
        });
        assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
        let owned = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_PARK_CHILD),
            DIAGNOSTIC_PARK_CHILD,
            window,
        );
        assert_eq!(owned.failure, Some(ChildHarnessFailure::Ledger));
        assert!(owned.child_id.is_none());
    }

    #[test]
    fn bounded_supervisor_full_contended_and_poisoned_ledger_never_spawn() {
        let mut owned = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_LEDGER_CHILD),
            DIAGNOSTIC_LEDGER_CHILD,
            std::time::Duration::from_secs(15),
        );
        owned.require_fixture_disposition().unwrap();
        assert!(owned.status.unwrap().success());
        assert!(!owned.child_unresolved_data());
    }

    #[test]
    fn bounded_supervisor_held_writer_prevents_completion_after_direct_child_exit_and_wipes_partial_data(
    ) {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let start = std::time::Instant::now();
        let window = std::time::Duration::from_secs(5);
        let (reader, mut writer) = UnixStream::pair().unwrap();
        writer
            .write_all(b"private partial diagnostic line")
            .unwrap();
        let mut owned = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_QUIET_CHILD),
            DIAGNOSTIC_QUIET_CHILD,
            std::time::Duration::ZERO,
        );
        owned.failure = None;
        owned.stderr = Some(std::fs::File::from(std::os::unix::io::OwnedFd::from(
            reader,
        )));
        let mut command = diagnostic_child_command(DIAGNOSTIC_QUIET_CHILD);
        command
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        spawn_in_diagnostic_root(&mut owned, &mut command, start, window, window).unwrap();
        drop(command);
        let mut owned = supervise_retained_child(owned);
        assert_eq!(owned.failure, Some(ChildHarnessFailure::Deadline));
        assert!(owned.status.unwrap().success());
        assert!(!owned.child_unresolved_data() && owned.stdout_done && !owned.stderr_done);
        assert!(!owned.termination_requested);
        assert_eq!(owned.diagnostics.stderr.consumed, 31);
        assert!(owned
            .diagnostics
            .stdout
            .bytes
            .iter()
            .chain(owned.diagnostics.stderr.bytes.iter())
            .all(|b| *b == 0));
        assert_eq!(owned.diagnostics.stdout.used, 0);
        assert_eq!(owned.diagnostics.stderr.used, 0);
        assert_eq!(
            owned.require_fixture_disposition(),
            Err(ChildHarnessFailure::Deadline)
        );
        drop(writer);
    }

    const DIAGNOSTIC_EXIT_CHILD: &str =
        "net::send_recv::pidfd::tests::bounded_diagnostic_exit_child";
    const DIAGNOSTIC_UNSUPPORTED_CHILD: &str =
        "net::send_recv::pidfd::tests::bounded_diagnostic_unsupported_child";

    #[test]
    #[ignore = "private nonzero-exit diagnostic child"]
    fn bounded_diagnostic_exit_child() {
        std::process::exit(9);
    }

    #[test]
    #[ignore = "private unsupported-exit diagnostic child"]
    fn bounded_diagnostic_unsupported_child() {
        std::process::exit(UNSUPPORTED_FIXTURE_EXIT);
    }

    #[test]
    fn bounded_supervisor_nonzero_and_unsupported_keep_real_status_and_require_cleanup() {
        for (case, code) in [
            (DIAGNOSTIC_EXIT_CHILD, 9),
            (DIAGNOSTIC_UNSUPPORTED_CHILD, UNSUPPORTED_FIXTURE_EXIT),
        ] {
            let mut output = collect_retained_child(
                diagnostic_child_command(case),
                case,
                std::time::Duration::from_secs(10),
            );
            assert_eq!(output.failure, None);
            assert_eq!(output.status.unwrap().code(), Some(code));
            assert!(!output.child_unresolved_data() && output.stdout_done && output.stderr_done);
            assert!(!output.termination_requested);
            // A real unsupported exit is not a successful singleton. Its
            // separate disposition requires actual closure and original cap.
            if code == UNSUPPORTED_FIXTURE_EXIT {
                output.require_unsupported_disposition().unwrap();
            } else {
                assert_eq!(
                    output.require_unsupported_disposition(),
                    Err(ChildHarnessFailure::ChildStatus)
                );
            }
            assert_eq!(
                output.require_fixture_disposition(),
                Err(ChildHarnessFailure::ChildStatus)
            );
            assert_eq!(output.failure, Some(ChildHarnessFailure::ChildStatus));
            // Even the unsupported route cannot repair a latched failure.
            assert_eq!(
                output.require_unsupported_disposition(),
                Err(ChildHarnessFailure::ChildStatus)
            );
        }
    }

    const DIAGNOSTIC_QUIET_CHILD: &str =
        "net::send_recv::pidfd::tests::bounded_diagnostic_quiet_child";
    const DIAGNOSTIC_DUAL_CHILD: &str =
        "net::send_recv::pidfd::tests::bounded_diagnostic_dual_child";
    const DIAGNOSTIC_FLOOD_CHILD: &str =
        "net::send_recv::pidfd::tests::bounded_diagnostic_flood_child";
    const DIAGNOSTIC_PARK_CHILD: &str =
        "net::send_recv::pidfd::tests::bounded_diagnostic_park_child";

    #[test]
    #[ignore = "private bounded diagnostic child"]
    fn bounded_diagnostic_quiet_child() {
        use std::io::Write;
        let mut line = [b'x'; 1024];
        line[1023] = b'\n';
        for _ in 0..128 {
            std::io::stderr().lock().write_all(&line).unwrap();
        }
    }

    #[test]
    #[ignore = "private bounded diagnostic child"]
    fn bounded_diagnostic_dual_child() {
        use std::io::Write;
        let mut line = [b'x'; 1024];
        line[1023] = b'\n';
        for _ in 0..64 {
            std::io::stdout().lock().write_all(&line).unwrap();
            std::io::stderr().lock().write_all(&line).unwrap();
        }
    }

    #[test]
    #[ignore = "private bounded diagnostic child"]
    fn bounded_diagnostic_flood_child() {
        use std::io::Write;
        let mut line = [b'x'; 1024];
        line[1023] = b'\n';
        for _ in 0..2048 {
            std::io::stderr().lock().write_all(&line).unwrap();
        }
    }

    #[test]
    #[ignore = "private bounded diagnostic child"]
    fn bounded_diagnostic_park_child() {
        loop {
            std::thread::park();
        }
    }

    fn diagnostic_child_command(case: &'static str) -> std::process::Command {
        let mut command = reexec_test_command().unwrap();
        command
            .args([
                "--exact",
                case,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .stdin(std::process::Stdio::null());
        command
    }

    #[test]
    fn bounded_supervisor_collects_actual_stderr_and_the_exact_quiet_singleton() {
        let mut owned = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_QUIET_CHILD),
            DIAGNOSTIC_QUIET_CHILD,
            std::time::Duration::from_secs(10),
        );
        assert_eq!(owned.failure, None);
        owned.require_fixture_disposition().unwrap();
        assert!(owned.status.unwrap().success());
        assert!(!owned.child_unresolved_data() && owned.stdout_done && owned.stderr_done);
        assert_eq!(owned.diagnostics.case_lines, 1);
        assert_eq!(owned.diagnostics.summary_lines, 1);
        assert!(owned.diagnostics.stderr.consumed >= 128 * 1024);
        assert!(!owned.termination_requested);
    }

    #[test]
    fn bounded_supervisor_drains_both_real_streams_without_forging_a_singleton() {
        let owned = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_DUAL_CHILD),
            DIAGNOSTIC_DUAL_CHILD,
            std::time::Duration::from_secs(10),
        );
        assert_eq!(
            owned.failure,
            Some(ChildHarnessFailure::Diagnostics(
                ChildDiagnosticError::Singleton
            ))
        );
        assert!(owned.status.unwrap().success());
        assert!(!owned.child_unresolved_data() && owned.stdout_done && owned.stderr_done);
        assert!(
            owned.diagnostics.stdout.consumed >= 64 * 1024
                && owned.diagnostics.stderr.consumed >= 64 * 1024
        );
        assert!(!owned.termination_requested);
    }

    #[test]
    fn bounded_supervisor_overflow_is_a_distinct_harness_refusal_with_actual_cleanup() {
        let owned = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_FLOOD_CHILD),
            DIAGNOSTIC_FLOOD_CHILD,
            std::time::Duration::from_secs(10),
        );
        assert_eq!(
            owned.failure,
            Some(ChildHarnessFailure::Diagnostics(
                ChildDiagnosticError::ByteLimit
            ))
        );
        assert!(!owned.child_unresolved_data() && owned.stdout_done && owned.stderr_done);
        assert!(owned.diagnostics.stderr.consumed > CHILD_DIAGNOSTIC_STREAM_BYTES);
        assert!(owned.status.is_some());
        // The actual status is separate: a requested kill can race natural
        // exit/abort and must not be relabelled the old resource failure.
        if !owned.termination_requested {
            assert!(owned.status.unwrap().success());
        }
    }

    #[test]
    fn bounded_supervisor_deadline_keeps_termination_distinct_from_original_test_failure() {
        let owned = collect_retained_child(
            diagnostic_child_command(DIAGNOSTIC_PARK_CHILD),
            DIAGNOSTIC_PARK_CHILD,
            std::time::Duration::from_secs(2),
        );
        assert_eq!(owned.failure, Some(ChildHarnessFailure::Deadline));
        assert!(owned.termination_requested);
        assert!(!owned.termination_failed);
        assert!(!owned.child_unresolved_data() && owned.status.is_some());
        assert!(owned.stdout_done && owned.stderr_done);
    }

    #[test]
    fn singleton_progress_is_four_closed_numbers_and_never_copies_foreign_text() {
        let first = format!("{RETAINED_PROGRESS}0 0 0 0\n");
        let last = format!("{RETAINED_PROGRESS}1 2 3 6\n");
        assert_eq!(
            retained_child_progress(first.as_bytes()),
            Some([0, 0, 0, 0])
        );
        assert_eq!(
            retained_child_progress(format!("{first}foreign text\n{last}tail\n").as_bytes()),
            Some([1, 2, 3, 6])
        );
        for bad in [
            "",
            "0 0 0",
            "0 0 0 0 extra",
            "2 0 0 0",
            "0 3 0 0",
            "0 0 4 0",
            "0 0 0 7",
            "00 0 0 0",
            "0 0 0 -1",
            "foreign 0 0 0",
        ] {
            assert_eq!(
                retained_child_progress(format!("{RETAINED_PROGRESS}{bad}\n").as_bytes()),
                None
            );
        }
        assert_eq!(retained_child_progress(b"unrelated private text"), None);
        // At most 2*3*4*7=168 static records from the actual loop. This bounds
        // only these diagnostic markers, not arbitrary child stdout/stderr.
        assert_eq!(last.len(), first.len());
        assert!(last.len() * 168 < 16 * 1024);
    }

    #[test]
    fn singleton_failure_metadata_excludes_raw_child_text() {
        assert_eq!(
            retained_child_failure(b"foreign private text"),
            (None, "unknown")
        );
        assert_eq!(
            retained_child_failure(b"src/other.rs:123:4 arbitrary"),
            (None, "unknown")
        );
        assert_eq!(
            retained_child_failure(b"src/net/send_recv/pidfd.rs:not-a-number"),
            (None, "unknown")
        );
        assert_eq!(retained_child_failure(b"src/net/send_recv/pidfd.rs:7:2 caught\nassertion failed: `(left == right)` src/net/send_recv/pidfd.rs:19:3 foreign"), (Some(19), "equality"));
        assert_eq!(
            retained_child_failure(b"fatal runtime error: failed to initiate panic"),
            (None, "unwind_setup")
        );
        // These fixed messages are emitted by Rust1.65's standard panic
        // runtime. A match categorizes text; it does not prove the abort cause.
        for (message, expected) in [
            (
                "fatal runtime error: Rust cannot catch foreign exceptions",
                "foreign_exception",
            ),
            (
                "fatal runtime error: Rust panics must be rethrown",
                "panic_not_rethrown",
            ),
            (
                "thread panicked while processing panic. aborting.",
                "panic_abort_text",
            ),
            (
                "thread panicked while panicking. aborting.",
                "panic_abort_text",
            ),
        ] {
            let input = format!("private fixture detail\n{message}\nmore private fixture detail");
            assert_eq!(retained_child_failure(input.as_bytes()), (None, expected));
        }
        for message in [
            "Rust cannot catch",
            "Rust panics",
            "thread panicked while",
            "foreign private text",
        ] {
            assert_eq!(
                retained_child_failure(message.as_bytes()),
                (None, "unknown")
            );
        }
    }

    #[test]
    fn abort_text_indicators_are_closed_partial_safe_and_preserve_old_priorities() {
        // Synthetic diagnostic DATA, not an actual allocator/kernel observation.
        for (message, expected) in [
            (
                "free(): double free detected in tcache 2",
                "allocator_abort_text",
            ),
            ("free(): invalid pointer", "allocator_abort_text"),
            ("munmap_chunk(): invalid pointer", "allocator_abort_text"),
            (
                "double free or corruption (fasttop)",
                "allocator_abort_text",
            ),
            ("double free or corruption (out)", "allocator_abort_text"),
            ("double free or corruption (!prev)", "allocator_abort_text"),
            ("malloc(): corrupted top size", "allocator_abort_text"),
            ("*** stack smashing detected ***", "stack_smash_text"),
            (
                "qemu: uncaught target signal 6 (Aborted) - core dumped",
                "qemu_sigabrt_text",
            ),
        ] {
            let input = format!("foreign private prefix\n{message}\nforeign private suffix");
            assert_eq!(retained_child_failure(input.as_bytes()), (None, expected));
            for end in 0..message.len() {
                assert_eq!(
                    retained_child_failure(&message.as_bytes()[..end]),
                    (None, "unknown")
                );
            }
            for (old, category) in [
                (
                    "fatal runtime error: failed to initiate panic",
                    "unwind_setup",
                ),
                (
                    "fatal runtime error: Rust cannot catch foreign exceptions",
                    "foreign_exception",
                ),
                (
                    "fatal runtime error: Rust panics must be rethrown",
                    "panic_not_rethrown",
                ),
                (
                    "thread panicked while panicking. aborting.",
                    "panic_abort_text",
                ),
                ("assertion failed: `(left == right)`", "equality"),
                ("called `Result::unwrap()` on an `Err`", "unwrap"),
                ("assertion failed", "assertion"),
            ] {
                for joined in [format!("{old}\n{message}"), format!("{message}\n{old}")] {
                    assert_eq!(retained_child_failure(joined.as_bytes()), (None, category));
                }
                for reverse in [false, true] {
                    let mut actual = BoundedChildDiagnostics::new("fixture::case");
                    let first = if reverse { old } else { message };
                    let second = if reverse { message } else { old };
                    // Feed real parser chunks across a partial line, then
                    // retain the old priority regardless of arrival order.
                    let cut = first.len() / 2;
                    actual.feed(true, &first.as_bytes()[..cut]).unwrap();
                    actual.feed(true, &first.as_bytes()[cut..]).unwrap();
                    actual.feed(true, b"\n").unwrap();
                    actual.feed(true, second.as_bytes()).unwrap();
                    actual.feed(true, b"\n").unwrap();
                    actual.eof(true).unwrap();
                    assert_eq!(actual.category, category);
                    assert_eq!(
                        actual.stderr.consumed,
                        (first.len() + second.len() + 2) as u64
                    );
                    assert_eq!(actual.stderr.used, 0);
                    assert!(actual.stderr.bytes.iter().all(|byte| *byte == 0));
                }
            }
        }
        for message in [
            "allocator state checked",
            "malloc()",
            "double free or corruption",
            "stack smashing detected",
            "qemu: uncaught target signal 6",
            "RUSTIX_CLOSED_CHILD_PANIC expected73",
            "foreign private text",
        ] {
            assert_eq!(
                retained_child_failure(message.as_bytes()),
                (None, "unknown")
            );
        }
    }

    #[test]
    fn singleton_plain_std_unwind_is_caught_without_any_received_resources() {
        const CASE: &str = "net::send_recv::pidfd::tests::singleton_plain_std_unwind_is_caught_without_any_received_resources";
        if !retained_case_child(CASE, false) {
            return;
        }
        // Independent baseline: no decoder, FD, packet or retained attempt.
        // Match the six deliberate unwinds in the resource fixture without
        // constructing any descriptor, packet or decoder state.
        for _ in 0..6 {
            let result = std::panic::catch_unwind(|| std::panic::panic_any(73_u8));
            assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
        }
    }

    #[test]
    fn singleton_fallible_std_unwind_is_caught_without_any_received_resources() {
        const CASE: &str = "net::send_recv::pidfd::tests::singleton_fallible_std_unwind_is_caught_without_any_received_resources";
        if !retained_case_child(CASE, false) {
            return;
        }
        // Match the retained fixture's actual Result<(), RecvPidfdError>,
        // AssertUnwindSafe mutable capture, full schedule and six u8 unwinds.
        // Unlike that fixture, this owns no descriptor, decoder or attempt.
        // This diagnostic baseline cannot qualify resource retention or turn
        // the original failing fixture into a pass.
        // The catch callback returns unit and publishes its actual Result only
        // at the old normal-return tail. This changes the HARNESS return shape,
        // not the call, schedule, error or panic under test. The independent
        // non-unit PowerPC diagnostic remains preserved outside this fixture.
        let mut visits = 0_u8;
        let mut unwinds = 0_u8;
        for iteration in 0..2 {
            for profile in 0..3 {
                for cut in 0..4 {
                    let checked: Result<(), RecvPidfdError> = match cut {
                        0 => Err(RecvPidfdError::Truncated),
                        1 if profile == 0 => Err(RecvPidfdError::UnexpectedAncillary),
                        1 => Err(RecvPidfdError::RightsCountMismatch),
                        2 => Err(RecvPidfdError::DescriptorNotCloexec),
                        _ => Ok(()),
                    };
                    let mut returned = None;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        visits += 1;
                        retained_test_progress(iteration, profile, cut, 0);
                        let result = checked;
                        retained_test_progress(iteration, profile, cut, 1);
                        if cut == 3 {
                            // The baseline success cut must hold its actual Ok,
                            // never an ignored Err followed by a caller panic.
                            assert_eq!(result, Ok(()));
                            std::panic::panic_any(73_u8);
                        }
                        returned = Some(result);
                    }));
                    retained_test_progress(iteration, profile, cut, 2);
                    if cut == 3 {
                        assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
                        assert!(
                            returned.is_none(),
                            "unwind must not publish a normal result"
                        );
                        unwinds += 1;
                    } else {
                        result.unwrap();
                        assert_eq!(
                            returned.expect("normal return must publish its actual result"),
                            checked
                        );
                    }
                    retained_test_progress(iteration, profile, cut, 3);
                }
            }
        }
        assert_eq!(visits, 24);
        assert_eq!(unwinds, 6);
    }

    #[test]
    fn singleton_std_owned_resources_unwind_without_the_control_parser() {
        const CASE: &str = "net::send_recv::pidfd::tests::singleton_std_owned_resources_unwind_without_the_control_parser";
        if !retained_case_child(CASE, false) {
            return;
        }
        // Resource-only comparison: no control buffer, receive, PIDFD, native
        // identity or authority is constructed. The real standard-library
        // owners remain OUTSIDE the caught callback, like the actual attempt.
        // This does not reproduce the attempt's exact ABI/stack layout.
        use std::os::unix::io::OwnedFd as StdOwnedFd;
        let mut visits = 0_u8;
        let mut unwinds = 0_u8;
        for iteration in 0..2_u8 {
            for profile in 0..3_u8 {
                for cut in 0..4_u8 {
                    let count = 1 + usize::from(profile) + usize::from(cut == 1);
                    let mut owned = Vec::<StdOwnedFd>::new();
                    let mut peers = Vec::new();
                    for _ in 0..count {
                        let (descriptor, peer) = UnixStream::pair().unwrap();
                        peer.set_nonblocking(true).unwrap();
                        owned.push(descriptor.into());
                        peers.push(peer);
                    }
                    // Match the actual inert error DATA and cut schedule;
                    // constructing it grants no receiver or native authority.
                    let checked: Result<(), RecvPidfdError> = match cut {
                        0 => Err(RecvPidfdError::Truncated),
                        1 if profile == 0 => Err(RecvPidfdError::UnexpectedAncillary),
                        1 => Err(RecvPidfdError::RightsCountMismatch),
                        2 => Err(RecvPidfdError::DescriptorNotCloexec),
                        _ => Ok(()),
                    };
                    let mut returned = None;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        visits += 1;
                        retained_test_progress(iteration, profile, cut, 0);
                        let result = checked;
                        retained_test_progress(iteration, profile, cut, 1);
                        if cut == 3 {
                            assert_eq!(result, Ok(()));
                            std::panic::panic_any(73_u8);
                        }
                        returned = Some(result);
                    }));
                    retained_test_progress(iteration, profile, cut, 2);
                    if cut == 3 {
                        assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
                        assert!(returned.is_none(), "unwind cannot publish a normal result");
                        unwinds += 1;
                    } else {
                        result.unwrap();
                        assert_eq!(returned.expect("actual normal result"), checked);
                    }
                    retained_test_progress(iteration, profile, cut, 3);
                    assert_eq!(owned.len(), count);
                    for peer in &mut peers {
                        retained_probe_open(peer);
                    }
                    // Probe twice without modelling a native refusal or
                    // extraction API. All actual standard owners are retained.
                    assert_eq!(owned.len(), count);
                    for peer in &mut peers {
                        retained_probe_open(peer);
                    }
                    retained_test_progress(iteration, profile, cut, 4);
                    drop(owned);
                    retained_test_progress(iteration, profile, cut, 5);
                    for peer in peers {
                        closed(peer);
                    }
                    retained_test_progress(iteration, profile, cut, 6);
                }
            }
        }
        assert_eq!(visits, 24);
        assert_eq!(unwinds, 6);
    }

    // Diagnostic child-only reporting comparator, never a panic converter.
    // The original default-hook fixtures and every original oracle stay intact.
    fn install_closed_child_panic_hook_comparator() {
        std::panic::set_hook(std::boxed::Box::new(|info| {
            use std::io::Write;
            let line: &[u8] = if info.payload().downcast_ref::<u8>() == Some(&73_u8) {
                b"RUSTIX_CLOSED_CHILD_PANIC expected73\n"
            } else {
                b"RUSTIX_CLOSED_CHILD_PANIC unexpected\n"
            };
            // A diagnostic write failure must not replace the actual payload.
            let _ = std::io::stderr().lock().write_all(line);
        }));
    }

    #[test]
    fn closed_child_hook_does_not_replace_an_unexpected_panic_payload() {
        const CASE: &str = "net::send_recv::pidfd::tests::closed_child_hook_does_not_replace_an_unexpected_panic_payload";
        if !retained_case_child(CASE, false) {
            return;
        }
        install_closed_child_panic_hook_comparator();
        let actual = std::panic::catch_unwind(|| std::panic::panic_any(19_u16));
        let payload = actual.unwrap_err();
        assert!(payload.downcast_ref::<u8>().is_none());
        assert_eq!(*payload.downcast::<u16>().unwrap(), 19_u16);
    }

    #[test]
    fn singleton_fallible_unwind_with_closed_child_hook_comparator() {
        const CASE : & str = "net::send_recv::pidfd::tests::singleton_fallible_unwind_with_closed_child_hook_comparator" ;
        if !retained_case_child(CASE, false) {
            return;
        }
        install_closed_child_panic_hook_comparator();
        let mut visits = 0_u8;
        let mut unwinds = 0_u8;
        for iteration in 0..2 {
            for profile in 0..3 {
                for cut in 0..4 {
                    let checked: Result<(), RecvPidfdError> = match cut {
                        0 => Err(RecvPidfdError::Truncated),
                        1 if profile == 0 => Err(RecvPidfdError::UnexpectedAncillary),
                        1 => Err(RecvPidfdError::RightsCountMismatch),
                        2 => Err(RecvPidfdError::DescriptorNotCloexec),
                        _ => Ok(()),
                    };
                    let mut returned = None;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        visits += 1;
                        retained_test_progress(iteration, profile, cut, 0);
                        let result = checked;
                        retained_test_progress(iteration, profile, cut, 1);
                        if cut == 3 {
                            assert_eq!(result, Ok(()));
                            std::panic::panic_any(73_u8);
                        }
                        returned = Some(result);
                    }));
                    retained_test_progress(iteration, profile, cut, 2);
                    if cut == 3 {
                        assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
                        assert!(
                            returned.is_none(),
                            "unwind must not publish a normal result"
                        );
                        unwinds += 1;
                    } else {
                        result.unwrap();
                        assert_eq!(
                            returned.expect("normal return must publish its actual result"),
                            checked
                        );
                    }
                    retained_test_progress(iteration, profile, cut, 3);
                }
            }
        }
        assert_eq!(visits, 24);
        assert_eq!(unwinds, 6);
    }

    #[test]
    fn retained_private_unwind_with_closed_child_hook_comparator() {
        const CASE : & str = "net::send_recv::pidfd::tests::retained_private_unwind_with_closed_child_hook_comparator" ;
        if !retained_case_child(CASE, false) {
            return;
        }
        install_closed_child_panic_hook_comparator();
        for iteration in 0..2 {
            for profile in [
                PidfdReceiveProfile::NoRights,
                PidfdReceiveProfile::OneRight,
                PidfdReceiveProfile::TwoRights,
            ] {
                let profile_index = match profile {
                    PidfdReceiveProfile::NoRights => 0,
                    PidfdReceiveProfile::OneRight => 1,
                    PidfdReceiveProfile::TwoRights => 2,
                    PidfdReceiveProfile::FourRights => {
                        unreachable!("existing three-profile schedule")
                    }
                };
                for cut in 0..4 {
                    let mut attempt = PidfdReceiveAttempt::new();
                    let (process, process_peer) = endpoint();
                    let mut peers = vec![process_peer];
                    if cut == 2 && profile == PidfdReceiveProfile::NoRights {
                        io::fcntl_setfd(&process, io::FdFlags::empty()).unwrap();
                    }
                    owned_record(&mut attempt.control, SCM_PIDFD, process);
                    credential_record(&mut attempt.control, 0);
                    let count = match profile {
                        PidfdReceiveProfile::NoRights => 0,
                        PidfdReceiveProfile::OneRight => 1,
                        PidfdReceiveProfile::TwoRights => 2,
                        PidfdReceiveProfile::FourRights => {
                            unreachable!("existing three-profile schedule")
                        }
                    };
                    let mut descriptors = Vec::new();
                    for index in 0..count {
                        let (right, peer) = endpoint();
                        if cut == 2 && index + 1 == count {
                            io::fcntl_setfd(&right, io::FdFlags::empty()).unwrap();
                        }
                        peers.push(peer);
                        descriptors.push(right);
                    }
                    if !descriptors.is_empty() {
                        rights::owned_rights(&mut attempt.control, descriptors);
                    }
                    if cut == 1 {
                        let (extra, peer) = endpoint();
                        peers.push(peer);
                        owned_record(&mut attempt.control, SCM_RIGHTS, extra);
                    }
                    let mut returned = None;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let flags = if cut == 0 {
                            ReturnFlags::TRUNC
                        } else {
                            ReturnFlags::empty()
                        };
                        retained_test_progress(iteration as u8, profile_index, cut as u8, 0);
                        let result = attempt.validate_received_data(1, flags, profile);
                        retained_test_progress(iteration as u8, profile_index, cut as u8, 1);
                        if cut == 3 {
                            assert_eq!(result, Ok(()));
                            std::panic::panic_any(73_u8);
                        }
                        returned = Some(result);
                    }));
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 2);
                    if cut == 3 {
                        assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
                        assert!(
                            returned.is_none(),
                            "unwind must not publish a normal result"
                        );
                    } else {
                        result.unwrap();
                        let error = returned
                            .expect("normal return must publish its actual validation result")
                            .unwrap_err();
                        assert_eq!(
                            error,
                            match cut {
                                0 => RecvPidfdError::Truncated,
                                1 if count == 0 => RecvPidfdError::UnexpectedAncillary,
                                1 => RecvPidfdError::RightsCountMismatch,
                                _ => RecvPidfdError::DescriptorNotCloexec,
                            }
                        );
                    }
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 3);
                    for peer in &mut peers {
                        retained_probe_open(peer);
                    }
                    attempt.refuse();
                    assert!(attempt.take_validated_data().is_none());
                    assert!(attempt.take_validated_data().is_none());
                    for peer in &mut peers {
                        retained_probe_open(peer);
                    }
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 4);
                    drop(attempt);
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 5);
                    for peer in peers {
                        closed(peer);
                    }
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 6);
                }
            }
        }
        let mut fresh = PidfdReceiveAttempt::new();
        assert!(fresh.take_validated_data().is_none());
        let (socket, _) = endpoint();
        assert!(matches!(
            fresh.receive_once(
                socket,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::NoRights
            ),
            Err(RecvPidfdError::AttemptSpent)
        ));
    }

    fn actual_probe_guard(source: &str, indent: usize, name: &str, kernel: bool) -> bool {
        let needle = format!("\n{}fn {name}() {{", " ".repeat(indent));
        let Some((_, body)) = source.split_once(&needle) else {
            return false;
        };
        let case = format!(
            "net::send_recv::pidfd::tests::{}{name}",
            if indent == 8 { "rights::" } else { "" }
        );
        let prefix = format!(
            "const CASE: &str = {case:?}; if !retained_case_child(CASE, {kernel}) {{ return; }}"
        );
        body.split_whitespace()
            .collect::<String>()
            .starts_with(&prefix.split_whitespace().collect::<String>())
    }

    #[test]
    fn actual_cleanup_probes_begin_only_after_the_exact_singleton_guard() {
        let source = include_str!("pidfd.rs");
        for (indent, name, kernel) in [
            (
                4,
                "independently_encoded_64bit_credentials_padding_preserves_later_fd",
                false,
            ),
            (
                4,
                "valid_zero_credential_data_keeps_one_owned_descriptor",
                false,
            ),
            (4, "error_and_early_drop_close_all_known_descriptors", false),
            (
                4,
                "negative_payloads_duplicates_and_malformed_credentials_clean_up",
                false,
            ),
            (4, "actual_kernel_packet_is_owned_and_cloexec", true),
            (
                4,
                "actual_unexpected_rights_and_payload_truncation_close_received_rights",
                true,
            ),
            (
                4,
                "actual_ancillary_truncation_closes_already_delivered_rights",
                true,
            ),
            (
                8,
                "synthetic_mixed_order_keeps_exact_owned_count_and_unavailable_pid",
                false,
            ),
            (
                8,
                "synthetic_refusals_close_all_descriptors_and_strict_receiver_stays_strict",
                false,
            ),
            (
                8,
                "malformed_rights_unknown_controls_and_empty_packets_refuse_and_close",
                false,
            ),
            (
                8,
                "borrowed_socket_profile_and_empty_destination_refuse_without_closing_socket",
                false,
            ),
            (
                4,
                "retained_private_errors_and_unwind_keep_the_actual_control_until_drop",
                false,
            ),
            (
                4,
                "singleton_plain_std_unwind_is_caught_without_any_received_resources",
                false,
            ),
            (
                4,
                "singleton_fallible_std_unwind_is_caught_without_any_received_resources",
                false,
            ),
            (4, "singleton_fallible_unwind_with_closed_child_hook_comparator", false),
            (4, "singleton_std_owned_resources_unwind_without_the_control_parser", false),
            (4, "retained_private_unwind_with_closed_child_hook_comparator", false),
            (4, "closed_child_hook_does_not_replace_an_unexpected_panic_payload", false),
            (4, "actual_retained_four_rights_preserve_kernel_order_and_one_shot_custody", true),
            (4, "actual_four_right_profile_refuses_every_wrong_count_and_legacy_profiles_refuse_four", true),
            (4, "retained_four_right_errors_and_unwind_keep_every_control_resource_until_drop", false),
            (4, "actual_four_right_partial_kernel_control_retains_installed_resources_until_drop", true),
            (4, "actual_retained_four_right_descriptor_zero_is_owned_and_cloexec", true),
        ] {
            assert!(actual_probe_guard(source, indent, name, kernel));
            assert!(!actual_probe_guard(source, indent, name, !kernel));
            let needle = format!("\n{}fn {name}() {{", " ".repeat(indent));
            let changed = source.replacen(&needle, &format!("{needle} let probe = endpoint();"), 1);
            assert_ne!(source, changed);
            assert!(!actual_probe_guard(&changed, indent, name, kernel));
        }
    }

    fn retained_case_child(case: &'static str, kernel: bool) -> bool {
        const MARKER: &str = "RUSTIX_RETAINED_RECEIVE_CASE";
        if std::env::var_os(MARKER).as_deref() == Some(std::ffi::OsStr::new(case)) {
            return true;
        }
        // Descriptors are still created only after the exact singleton exec.
        // Only the diagnostic transport changes; the original case is intact.
        let mut command = reexec_test_command().unwrap();
        command
            .env(MARKER, case)
            .args(["--exact", case, "--nocapture", "--test-threads=1"])
            .stdin(std::process::Stdio::null());
        let mut output = collect_retained_child(command, case, std::time::Duration::from_secs(120));
        let label = case.rsplit("::").next().unwrap();
        let unsupported = kernel
            && output.status.as_ref().and_then(|status| status.code())
                == Some(UNSUPPORTED_FIXTURE_EXIT);
        let disposition = if unsupported {
            // Unsupported remains nonqualification, but never excuses an
            // unresolved child, failed collection, missing EOF or abandoned
            // root. It does not use the successful singleton oracle.
            output.require_unsupported_disposition()
        } else {
            output.require_fixture_disposition()
        };
        assert!(
            disposition.is_ok(),
            "isolated pidfd singleton refused: failure {:?}, exit {:?}, signal {:?}, reaped {}, eof {:?}, termination requested {}, termination failed {}, bytes {:?}, elapsed {:?}, closed metadata {:?}, last progress {:?}",
            output.failure,
            output.status.as_ref().and_then(|status|status.code()),
            output.status.as_ref().and_then(std::os::unix::process::ExitStatusExt::signal),
            !output.child_unresolved_data(), (output.stdout_done, output.stderr_done),
            output.termination_requested, output.termination_failed,
            (output.diagnostics.stdout.consumed, output.diagnostics.stderr.consumed),
            output.elapsed, (output.diagnostics.location, output.diagnostics.category),
            output.diagnostics.progress_data(),
        );
        if unsupported {
            kernel_outcome(label, "UNSUPPORTED SO_PASSPIDFD NOPROTOOPT");
        } else if kernel {
            kernel_outcome(label, "PASS");
        }
        false
    }

    fn retained_launcher_guard(source: &str) -> bool {
        let Some((_, tail)) = source.split_once("\n    fn retained_case_child(") else {
            return false;
        };
        let Some((body, _)) = tail.split_once("\n    fn retained_launcher_guard(") else {
            return false;
        };
        body.matches("collect_retained_child(").count() == 1
            && body.matches("require_fixture_disposition()").count() == 1
            && body.matches("require_unsupported_disposition()").count() == 1
            && body.matches("disposition.is_ok()").count() == 1
            && !body.contains(".output()")
            && !body.contains("wait_with_output")
            && body.find("disposition.is_ok()").unwrap() < body.find("kernel_outcome(").unwrap()
    }

    #[test]
    fn actual_retained_launcher_requires_bounded_disposition_before_any_outcome() {
        let source = include_str!("pidfd.rs");
        assert!(retained_launcher_guard(source));
        for target in [
            "collect_retained_child(",
            "require_fixture_disposition()",
            "require_unsupported_disposition()",
            "disposition.is_ok()",
        ] {
            let start = source.find("\n    fn retained_case_child(").unwrap();
            let mut changed = source[..start].to_owned();
            changed.push_str(&source[start..].replacen(target, "bypassed()", 1));
            assert_ne!(source, changed);
            assert!(!retained_launcher_guard(&changed));
        }
    }

    fn retained_probe_open(peer: &mut UnixStream) {
        assert_eq!(
            peer.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn retained_private_errors_and_unwind_keep_the_actual_control_until_drop() {
        const CASE: &str = "net::send_recv::pidfd::tests::retained_private_errors_and_unwind_keep_the_actual_control_until_drop";
        if !retained_case_child(CASE, false) {
            return;
        }
        // Keep the actual validation and every resource/probe at the same
        // point. Only this catch callback's HARNESS return becomes unit; the
        // actual Result is installed at its old normal-return tail. A panic
        // must leave that slot empty, never publish or recompute a result.
        for iteration in 0..2 {
            for profile in [
                PidfdReceiveProfile::NoRights,
                PidfdReceiveProfile::OneRight,
                PidfdReceiveProfile::TwoRights,
            ] {
                let profile_index = match profile {
                    PidfdReceiveProfile::NoRights => 0,
                    PidfdReceiveProfile::OneRight => 1,
                    PidfdReceiveProfile::TwoRights => 2,
                    PidfdReceiveProfile::FourRights => {
                        unreachable!("existing three-profile schedule")
                    }
                };
                for cut in 0..4 {
                    let mut attempt = PidfdReceiveAttempt::new();
                    let (process, process_peer) = endpoint();
                    let mut peers = vec![process_peer];
                    if cut == 2 && profile == PidfdReceiveProfile::NoRights {
                        io::fcntl_setfd(&process, io::FdFlags::empty()).unwrap();
                    }
                    owned_record(&mut attempt.control, SCM_PIDFD, process);
                    credential_record(&mut attempt.control, 0);
                    let count = match profile {
                        PidfdReceiveProfile::NoRights => 0,
                        PidfdReceiveProfile::OneRight => 1,
                        PidfdReceiveProfile::TwoRights => 2,
                        PidfdReceiveProfile::FourRights => {
                            unreachable!("existing three-profile schedule")
                        }
                    };
                    let mut descriptors = Vec::new();
                    for index in 0..count {
                        let (right, peer) = endpoint();
                        if cut == 2 && index + 1 == count {
                            io::fcntl_setfd(&right, io::FdFlags::empty()).unwrap();
                        }
                        peers.push(peer);
                        descriptors.push(right);
                    }
                    if !descriptors.is_empty() {
                        rights::owned_rights(&mut attempt.control, descriptors);
                    }
                    if cut == 1 {
                        let (extra, peer) = endpoint();
                        peers.push(peer);
                        owned_record(&mut attempt.control, SCM_RIGHTS, extra);
                    }
                    let mut returned = None;
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let flags = if cut == 0 {
                            ReturnFlags::TRUNC
                        } else {
                            ReturnFlags::empty()
                        };
                        retained_test_progress(iteration as u8, profile_index, cut as u8, 0);
                        let result = attempt.validate_received_data(1, flags, profile);
                        retained_test_progress(iteration as u8, profile_index, cut as u8, 1);
                        if cut == 3 {
                            // This cut is AFTER actual successful validation,
                            // never an ignored Err followed by a caller panic.
                            assert_eq!(result, Ok(()));
                            std::panic::panic_any(73_u8);
                        }
                        returned = Some(result);
                    }));
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 2);
                    if cut == 3 {
                        assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
                        assert!(
                            returned.is_none(),
                            "unwind must not publish a normal result"
                        );
                    } else {
                        result.unwrap();
                        let error = returned
                            .expect("normal return must publish its actual validation result")
                            .unwrap_err();
                        assert_eq!(
                            error,
                            match cut {
                                0 => RecvPidfdError::Truncated,
                                1 if count == 0 => RecvPidfdError::UnexpectedAncillary,
                                1 => RecvPidfdError::RightsCountMismatch,
                                _ => RecvPidfdError::DescriptorNotCloexec,
                            }
                        );
                    }
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 3);
                    for peer in &mut peers {
                        retained_probe_open(peer);
                    }
                    attempt.refuse();
                    // Reused extraction permanently refuses but never clears
                    // already acquired resources, even after a caller unwind.
                    assert!(attempt.take_validated_data().is_none());
                    assert!(attempt.take_validated_data().is_none());
                    for peer in &mut peers {
                        retained_probe_open(peer);
                    }
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 4);
                    drop(attempt);
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 5);
                    for peer in peers {
                        closed(peer);
                    }
                    retained_test_progress(iteration as u8, profile_index, cut as u8, 6);
                }
            }
        }
        let mut fresh = PidfdReceiveAttempt::new();
        assert!(fresh.take_validated_data().is_none());
        let (socket, _) = endpoint();
        assert!(matches!(
            fresh.receive_once(
                socket,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::NoRights
            ),
            Err(RecvPidfdError::AttemptSpent)
        ));
    }

    #[test]
    fn actual_retained_no_rights_keeps_descriptor_zero_and_spends_extraction_once() {
        const CASE: &str = "net::send_recv::pidfd::tests::actual_retained_no_rights_keeps_descriptor_zero_and_spends_extraction_once";
        if !retained_case_child(CASE, true) {
            return;
        }
        let Some((sender, receiver)) = sockets() else {
            unsupported_fixture(CASE);
        };
        crate::net::send(&sender, b"x", SendFlags::empty()).unwrap();
        let mut attempt = PidfdReceiveAttempt::new();
        // SAFETY: Only this post-exec singleton child owns the parent's explicit
        // null stdin, and no other case or caller can use descriptor zero.
        assert_eq!(unsafe { libc::close(0) }, 0);
        attempt
            .receive_once(
                &receiver,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::NoRights,
            )
            .unwrap();
        let packet = attempt.take_validated_data().unwrap();
        let ReceivedPidfdTransferPacket::NoRights(packet) = packet else {
            panic!("wrong retained profile")
        };
        assert_eq!(packet.process.as_raw_fd(), 0);
        assert!(attempt.take_validated_data().is_none());
        assert!(io::fcntl_getfd(&packet.process)
            .unwrap()
            .contains(io::FdFlags::CLOEXEC));
        drop(attempt);
        assert!(io::fcntl_getfd(&packet.process).is_ok());
        drop(packet);
    }

    #[test]
    fn actual_retained_wrong_profile_keeps_received_right_until_later_drop() {
        const CASE: &str = "net::send_recv::pidfd::tests::actual_retained_wrong_profile_keeps_received_right_until_later_drop";
        if !retained_case_child(CASE, true) {
            return;
        }
        let Some((sender, receiver)) = sockets() else {
            unsupported_fixture(CASE);
        };
        let (right, mut peer) = endpoint();
        send_rights(&sender, &right, b"x");
        drop(right);
        let mut attempt = PidfdReceiveAttempt::new();
        assert!(matches!(
            attempt.receive_once(
                &receiver,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::NoRights
            ),
            Err(RecvPidfdError::UnexpectedAncillary)
        ));
        retained_probe_open(&mut peer);
        assert!(attempt.take_validated_data().is_none());
        retained_probe_open(&mut peer);
        drop(attempt);
        closed(peer);
    }

    #[test]
    fn actual_retained_all_three_profiles_transfer_once_without_early_cleanup() {
        const CASE: &str = "net::send_recv::pidfd::tests::actual_retained_all_three_profiles_transfer_once_without_early_cleanup";
        if !retained_case_child(CASE, true) {
            return;
        }
        let Some(probe) = sockets() else {
            unsupported_fixture(CASE);
        };
        drop(probe);
        for _ in 0..2 {
            for profile in [
                PidfdReceiveProfile::NoRights,
                PidfdReceiveProfile::OneRight,
                PidfdReceiveProfile::TwoRights,
            ] {
                let (sender, receiver) = sockets().expect("socket capability changed");
                let count = match profile {
                    PidfdReceiveProfile::NoRights => 0,
                    PidfdReceiveProfile::OneRight => 1,
                    PidfdReceiveProfile::TwoRights => 2,
                    PidfdReceiveProfile::FourRights => {
                        unreachable!("existing three-profile schedule")
                    }
                };
                let mut peers = Vec::new();
                let descriptors = (0..count)
                    .map(|_| {
                        let (fd, peer) = endpoint();
                        peers.push(peer);
                        fd
                    })
                    .collect::<Vec<_>>();
                if count == 0 {
                    crate::net::send(&sender, b"x", SendFlags::empty()).unwrap();
                } else {
                    rights::send_many(&sender, &descriptors, b"x");
                }
                drop(descriptors);
                let mut attempt = PidfdReceiveAttempt::new();
                attempt
                    .receive_once(&receiver, &mut [IoSliceMut::new(&mut [0])], profile)
                    .unwrap();
                for peer in &mut peers {
                    retained_probe_open(peer);
                }
                let packet = attempt.take_validated_data().unwrap();
                let actual_count = match &packet {
                    ReceivedPidfdTransferPacket::NoRights(_) => 0,
                    ReceivedPidfdTransferPacket::Rights(packet) => match &packet.rights {
                        ReceivedPidfdRights::One(_) => 1,
                        ReceivedPidfdRights::Two(_) => 2,
                    },
                    ReceivedPidfdTransferPacket::FourRights { .. } => 4,
                };
                assert_eq!(actual_count, count);
                assert!(attempt.take_validated_data().is_none());
                assert!(matches!(
                    attempt.receive_once(&receiver, &mut [IoSliceMut::new(&mut [0])], profile),
                    Err(RecvPidfdError::AttemptSpent)
                ));
                attempt.refuse();
                drop(attempt);
                for peer in &mut peers {
                    retained_probe_open(peer);
                }
                drop(packet);
                for peer in peers {
                    closed(peer);
                }
            }
        }
        let (sender, receiver) = sockets().expect("socket capability changed");
        let mut attempt = PidfdReceiveAttempt::new();
        assert!(matches!(
            attempt.receive_once(
                &receiver,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::NoRights
            ),
            Err(RecvPidfdError::Io(io::Errno::AGAIN))
        ));
        crate::net::send(&sender, b"x", SendFlags::empty()).unwrap();
        assert!(matches!(
            attempt.receive_once(
                &receiver,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::NoRights
            ),
            Err(RecvPidfdError::AttemptSpent)
        ));
        let untouched = recv_pidfd_packet(&receiver, &mut [IoSliceMut::new(&mut [0])]).unwrap();
        assert_eq!(untouched.bytes, 1);
    }

    #[test]
    fn actual_retained_four_rights_preserve_kernel_order_and_one_shot_custody() {
        const CASE: &str = "net::send_recv::pidfd::tests::actual_retained_four_rights_preserve_kernel_order_and_one_shot_custody";
        if !retained_case_child(CASE, true) {
            return;
        }
        let Some(probe) = sockets() else {
            unsupported_fixture(CASE);
        };
        drop(probe);
        for _ in 0..2 {
            let (sender, receiver) = sockets().expect("socket capability changed");
            let mut peers = Vec::new();
            let descriptors = (0..4)
                .map(|_| {
                    let (fd, peer) = endpoint();
                    peers.push(peer);
                    fd
                })
                .collect::<Vec<_>>();
            rights::send_many(&sender, &descriptors, b"four");
            drop(descriptors);
            let mut attempt = PidfdReceiveAttempt::new();
            let mut bytes = [0; 4];
            attempt
                .receive_once(
                    &receiver,
                    &mut [IoSliceMut::new(&mut bytes)],
                    PidfdReceiveProfile::FourRights,
                )
                .unwrap();
            assert_eq!(&bytes, b"four");
            for peer in &mut peers {
                retained_probe_open(peer);
            }
            let packet = attempt.take_validated_data().unwrap();
            assert!(attempt.take_validated_data().is_none());
            assert!(matches!(
                attempt.receive_once(
                    &receiver,
                    &mut [IoSliceMut::new(&mut [0])],
                    PidfdReceiveProfile::FourRights
                ),
                Err(RecvPidfdError::AttemptSpent)
            ));
            attempt.refuse();
            drop(attempt);
            let ReceivedPidfdTransferPacket::FourRights { packet, rights } = packet else {
                panic!("wrong fixed four-right profile")
            };
            assert!(io::fcntl_getfd(&packet.process)
                .unwrap()
                .contains(io::FdFlags::CLOEXEC));
            // Distinguishable socket resources prove kernel order mechanically;
            // these are not authenticated actor PIDFDs or native owners.
            for (index, (right, peer)) in rights.iter().zip(&mut peers).enumerate() {
                assert!(io::fcntl_getfd(right)
                    .unwrap()
                    .contains(io::FdFlags::CLOEXEC));
                assert_eq!(io::write(right, &[index as u8]).unwrap(), 1);
                let mut observed = [255];
                peer.read_exact(&mut observed).unwrap();
                assert_eq!(observed, [index as u8]);
            }
            drop(rights);
            drop(packet);
            for peer in peers {
                closed(peer);
            }
        }
        let (sender, receiver) = sockets().expect("socket capability changed");
        let mut attempt = PidfdReceiveAttempt::new();
        assert!(matches!(
            attempt.receive_once(
                &receiver,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::FourRights
            ),
            Err(RecvPidfdError::Io(io::Errno::AGAIN))
        ));
        let mut peers = Vec::new();
        let descriptors = (0..4)
            .map(|_| {
                let (fd, peer) = endpoint();
                peers.push(peer);
                fd
            })
            .collect::<Vec<_>>();
        rights::send_many(&sender, &descriptors, b"x");
        drop(descriptors);
        assert!(matches!(
            attempt.receive_once(
                &receiver,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::FourRights
            ),
            Err(RecvPidfdError::AttemptSpent)
        ));
        // Independently observe the untouched queued packet mechanically.
        // This new library DATA holder is NOT a protocol retry or native grant;
        // the genuine caller must keep its failed whole context terminal.
        let mut untouched = PidfdReceiveAttempt::new();
        untouched
            .receive_once(
                &receiver,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::FourRights,
            )
            .unwrap();
        drop(untouched);
        drop(attempt);
        for peer in peers {
            closed(peer);
        }
    }

    #[test]
    fn actual_four_right_profile_refuses_every_wrong_count_and_legacy_profiles_refuse_four() {
        const CASE: &str = "net::send_recv::pidfd::tests::actual_four_right_profile_refuses_every_wrong_count_and_legacy_profiles_refuse_four";
        if !retained_case_child(CASE, true) {
            return;
        }
        let Some(probe) = sockets() else {
            unsupported_fixture(CASE);
        };
        drop(probe);
        for (profile, count) in [
            (PidfdReceiveProfile::FourRights, 0),
            (PidfdReceiveProfile::FourRights, 1),
            (PidfdReceiveProfile::FourRights, 2),
            (PidfdReceiveProfile::FourRights, 3),
            (PidfdReceiveProfile::FourRights, 5),
            (PidfdReceiveProfile::NoRights, 4),
            (PidfdReceiveProfile::OneRight, 4),
            (PidfdReceiveProfile::TwoRights, 4),
        ] {
            let (sender, receiver) = sockets().expect("socket capability changed");
            let mut peers = Vec::new();
            let descriptors = (0..count)
                .map(|_| {
                    let (fd, peer) = endpoint();
                    peers.push(peer);
                    fd
                })
                .collect::<Vec<_>>();
            if count == 0 {
                crate::net::send(&sender, b"x", SendFlags::empty()).unwrap();
            } else {
                rights::send_many(&sender, &descriptors, b"x");
            }
            drop(descriptors);
            let mut attempt = PidfdReceiveAttempt::new();
            let result = attempt.receive_once(&receiver, &mut [IoSliceMut::new(&mut [0])], profile);
            assert_eq!(
                result.unwrap_err(),
                if profile == PidfdReceiveProfile::NoRights {
                    RecvPidfdError::UnexpectedAncillary
                } else {
                    RecvPidfdError::RightsCountMismatch
                }
            );
            for peer in &mut peers {
                retained_probe_open(peer);
            }
            assert!(attempt.take_validated_data().is_none());
            assert!(matches!(
                attempt.receive_once(
                    &receiver,
                    &mut [IoSliceMut::new(&mut [0])],
                    PidfdReceiveProfile::FourRights
                ),
                Err(RecvPidfdError::AttemptSpent)
            ));
            attempt.refuse();
            for peer in &mut peers {
                retained_probe_open(peer);
            }
            drop(attempt);
            for peer in peers {
                closed(peer);
            }
        }
        // The separate pre-existing one/two-right API is unchanged. It must
        // reject four and perform its documented immediate refusal cleanup.
        for count in [PidfdRightsCount::One, PidfdRightsCount::Two] {
            let (sender, receiver) = sockets().expect("socket capability changed");
            let mut peers = Vec::new();
            let descriptors = (0..4)
                .map(|_| {
                    let (fd, peer) = endpoint();
                    peers.push(peer);
                    fd
                })
                .collect::<Vec<_>>();
            rights::send_many(&sender, &descriptors, b"x");
            drop(descriptors);
            assert!(matches!(
                recv_pidfd_rights_packet(&receiver, &mut [IoSliceMut::new(&mut [0])], count),
                Err(RecvPidfdError::RightsCountMismatch)
            ));
            for peer in peers {
                closed(peer);
            }
        }
    }

    #[test]
    fn retained_four_right_errors_and_unwind_keep_every_control_resource_until_drop() {
        const CASE: &str = "net::send_recv::pidfd::tests::retained_four_right_errors_and_unwind_keep_every_control_resource_until_drop";
        if !retained_case_child(CASE, false) {
            return;
        }
        // Corrupted ancillary DATA with real owned probe descriptors, not a
        // fabricated native process, actor, courier or authentication witness.
        for cut in 0..4 {
            let mut attempt = PidfdReceiveAttempt::new();
            let (process, process_peer) = endpoint();
            let mut peers = vec![process_peer];
            owned_record(&mut attempt.control, SCM_PIDFD, process);
            credential_record(&mut attempt.control, 0);
            let descriptors = (0..4)
                .map(|index| {
                    let (fd, peer) = endpoint();
                    if cut == 2 && index == 3 {
                        io::fcntl_setfd(&fd, io::FdFlags::empty()).unwrap();
                    }
                    peers.push(peer);
                    fd
                })
                .collect::<Vec<_>>();
            rights::owned_rights(&mut attempt.control, descriptors);
            if cut == 1 {
                credential_record(&mut attempt.control, 1);
            }
            let requested = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let result = attempt.validate_received_data(
                    1,
                    if cut == 0 {
                        ReturnFlags::CTRUNC
                    } else {
                        ReturnFlags::empty()
                    },
                    PidfdReceiveProfile::FourRights,
                );
                if cut == 3 {
                    // The unwind cut follows actual successful validation.
                    assert_eq!(result, Ok(()));
                    std::panic::panic_any(73_u8);
                }
                result
            }));
            if cut == 3 {
                assert_eq!(*requested.unwrap_err().downcast::<u8>().unwrap(), 73);
            } else {
                assert_eq!(
                    requested.unwrap().unwrap_err(),
                    match cut {
                        0 => RecvPidfdError::Truncated,
                        1 => RecvPidfdError::DuplicateCredentials,
                        _ => RecvPidfdError::DescriptorNotCloexec,
                    }
                );
            }
            for peer in &mut peers {
                retained_probe_open(peer);
            }
            attempt.refuse();
            assert!(attempt.take_validated_data().is_none());
            for peer in &mut peers {
                retained_probe_open(peer);
            }
            drop(attempt);
            for peer in peers {
                closed(peer);
            }
        }
    }

    #[test]
    fn actual_four_right_partial_kernel_control_retains_installed_resources_until_drop() {
        const CASE: &str = "net::send_recv::pidfd::tests::actual_four_right_partial_kernel_control_retains_installed_resources_until_drop";
        if !retained_case_child(CASE, true) {
            return;
        }
        let Some((sender, receiver)) = sockets() else {
            unsupported_fixture(CASE);
        };
        let mut peers = Vec::new();
        let descriptors = (0..4)
            .map(|_| {
                let (fd, peer) = endpoint();
                peers.push(peer);
                fd
            })
            .collect::<Vec<_>>();
        rights::send_many(&sender, &descriptors, b"x");
        drop(descriptors);
        let mut attempt = PidfdReceiveAttempt::new();
        // Less than the whole PIDFD/credentials/four-right grammar. The
        // kernel owns undelivered rights; retain every actually installed one.
        attempt.control.capacity_limit = crate::cmsg_space!(ScmCredentials(1), ScmRights(4));
        assert!(matches!(
            attempt.receive_once(
                &receiver,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::FourRights
            ),
            Err(RecvPidfdError::Truncated)
        ));
        let mut retained_rights = 0;
        let mut partition = Vec::new();
        for peer in &mut peers {
            match peer.read(&mut [0]) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    retained_rights += 1;
                    partition.push(true);
                }
                Ok(0) => partition.push(false),
                _ => panic!("unexpected controlled probe outcome"),
            }
        }
        let mut cursor = 0;
        let mut retained_process = 0;
        while let Ok(Some(record)) = attempt.control.record(cursor) {
            cursor = record.next;
            if record.level == SOL_SOCKET
                && record.kind == SCM_PIDFD
                && record.length == size_of::<i32>()
                && attempt.control.integer(record.payload) >= 0
            {
                attempt.control.descriptor_cloexec(record.payload).unwrap();
                retained_process += 1;
            }
        }
        assert!(
            retained_rights + retained_process > 0,
            "actual partial installed resource required"
        );
        attempt.refuse();
        assert!(attempt.take_validated_data().is_none());
        for (peer, retained) in peers.iter_mut().zip(partition) {
            if retained {
                retained_probe_open(peer);
            } else {
                assert_eq!(peer.read(&mut [0]).unwrap(), 0);
            }
        }
        drop(attempt);
        for peer in peers {
            closed(peer);
        }
    }

    #[test]
    fn actual_retained_four_right_descriptor_zero_is_owned_and_cloexec() {
        const CASE: &str = "net::send_recv::pidfd::tests::actual_retained_four_right_descriptor_zero_is_owned_and_cloexec";
        if !retained_case_child(CASE, true) {
            return;
        }
        let Some((sender, receiver)) = sockets() else {
            unsupported_fixture(CASE);
        };
        let mut peers = Vec::new();
        let descriptors = (0..4)
            .map(|_| {
                let (fd, peer) = endpoint();
                peers.push(peer);
                fd
            })
            .collect::<Vec<_>>();
        rights::send_many(&sender, &descriptors, b"x");
        drop(descriptors);
        let mut attempt = PidfdReceiveAttempt::new();
        // SAFETY: Only this post-exec singleton owns its explicit null stdin;
        // no other case/caller may use descriptor zero here.
        assert_eq!(unsafe { libc::close(0) }, 0);
        attempt
            .receive_once(
                &receiver,
                &mut [IoSliceMut::new(&mut [0])],
                PidfdReceiveProfile::FourRights,
            )
            .unwrap();
        let packet = attempt.take_validated_data().unwrap();
        let ReceivedPidfdTransferPacket::FourRights { packet, rights } = packet else {
            panic!("wrong fixed four-right profile")
        };
        assert_eq!(
            core::iter::once(&packet.process)
                .chain(rights.iter())
                .filter(|fd| fd.as_raw_fd() == 0)
                .count(),
            1
        );
        for fd in core::iter::once(&packet.process).chain(rights.iter()) {
            assert!(io::fcntl_getfd(fd).unwrap().contains(io::FdFlags::CLOEXEC));
        }
        assert!(attempt.take_validated_data().is_none());
        drop(attempt);
        for fd in core::iter::once(&packet.process).chain(rights.iter()) {
            assert!(io::fcntl_getfd(fd).is_ok());
        }
        drop(rights);
        drop(packet);
        for peer in peers {
            closed(peer);
        }
    }

    fn fixed_four_profile_is_closed(source: &str) -> bool {
        fn variants(source: &str, name: &str) -> Option<Vec<String>> {
            let marker = format!("pub enum {name} {{");
            if source.matches(&marker).count() != 1 {
                return None;
            }
            Some(
                source
                    .split_once(&marker)?
                    .1
                    .split_once('}')?
                    .0
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with("///"))
                    .map(str::to_owned)
                    .collect(),
            )
        }
        variants(source, "PidfdRightsCount") == Some(vec!["One,".into(), "Two,".into()])
            && variants(source, "PidfdReceiveProfile")
                == Some(vec![
                    "NoRights,".into(),
                    "OneRight,".into(),
                    "TwoRights,".into(),
                    "FourRights,".into(),
                ])
            && source.matches("rights: [OwnedFd; 4],").count() == 1
            && source
                .matches("PidfdReceiveProfile::FourRights => 4,")
                .count()
                == 1
    }

    #[test]
    fn actual_four_profile_is_fixed_and_does_not_expand_the_legacy_count_api() {
        let source = include_str!("pidfd.rs")
            .split("#[cfg(all(test, feature = \"std\"))]")
            .next()
            .unwrap();
        assert!(fixed_four_profile_is_closed(source));
        for (old, new) in [
            ("    Two,\n", "    Two,\n    Four,\n"),
            ("    FourRights,\n", "    FourRights,\n    Many(usize),\n"),
            ("rights: [OwnedFd; 4],", "rights: Vec<OwnedFd>,"),
            (
                "PidfdReceiveProfile::FourRights => 4,",
                "PidfdReceiveProfile::FourRights => 5,",
            ),
        ] {
            assert_eq!(source.matches(old).count(), 1);
            assert!(!fixed_four_profile_is_closed(&source.replacen(old, new, 1)));
        }
    }

    #[test]
    fn kernel_abi_constant_and_record_spaces_match_independent_offsets() {
        assert_eq!(SCM_PIDFD, 4);
        // These fixed Linux ABI expectations are deliberately independent of
        // the decoder and test builder. The libc64-musl header is align4 but
        // credentials still occupy 32 bytes, not 28.
        let (header, credentials, descriptor) = if size_of::<usize>() == 8 {
            (16, 32, 24)
        } else {
            (12, 24, 16)
        };
        assert_eq!(unsafe { c::CMSG_LEN(0) } as usize, header);
        assert_eq!(unsafe { c::CMSG_SPACE(12) } as usize, credentials);
        assert_eq!(unsafe { c::CMSG_SPACE(4) } as usize, descriptor);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn independently_encoded_64bit_credentials_padding_preserves_later_fd() {
        const CASE: &str = "net::send_recv::pidfd::tests::independently_encoded_64bit_credentials_padding_preserves_later_fd";
        if !retained_case_child(CASE, false) {
            return;
        }
        let (owned, peer) = endpoint();
        let mut control = KernelPidfdControl::new();
        assert_eq!(size_of::<c::cmsghdr>(), 16);
        // Fixed wire offsets, not record(), CMSG_SPACE or decoder arithmetic.
        // SAFETY: C integer headers permit all-zero initialization.
        let mut credentials_header: c::cmsghdr = unsafe { core::mem::zeroed() };
        credentials_header.cmsg_len = 28;
        credentials_header.cmsg_level = SOL_SOCKET as _;
        credentials_header.cmsg_type = SCM_CREDENTIALS as _;
        // SAFETY: Complete header in the fixed initialized test storage.
        unsafe {
            control
                .storage
                .bytes
                .as_mut_ptr()
                .cast::<c::cmsghdr>()
                .write_unaligned(credentials_header);
        }
        control.storage.bytes[16..20].copy_from_slice(&1_i32.to_ne_bytes());
        control.storage.bytes[20..24].copy_from_slice(&1_u32.to_ne_bytes());
        control.storage.bytes[24..28].copy_from_slice(&2_u32.to_ne_bytes());
        // Four padding bytes [28..32] precede the next installed FD header.
        let mut process_header: c::cmsghdr = unsafe { core::mem::zeroed() };
        process_header.cmsg_len = 20;
        process_header.cmsg_level = SOL_SOCKET as _;
        process_header.cmsg_type = SCM_PIDFD as _;
        unsafe {
            control
                .storage
                .bytes
                .as_mut_ptr()
                .add(32)
                .cast::<c::cmsghdr>()
                .write_unaligned(process_header);
        }
        let raw = owned.into_raw_fd();
        control.storage.bytes[48..52].copy_from_slice(&raw.to_ne_bytes());
        control.initialized = 56;
        let packet = decode_packet(1, ReturnFlags::empty(), &mut control).unwrap();
        drop(control);
        drop(packet);
        closed(peer);

        // The same independent framing must clean a later FD on an earlier
        // protocol failure, not just on successful extraction.
        let (owned, peer) = endpoint();
        let mut control = KernelPidfdControl::new();
        unsafe {
            control
                .storage
                .bytes
                .as_mut_ptr()
                .cast::<c::cmsghdr>()
                .write_unaligned(credentials_header);
        }
        control.storage.bytes[16..20].copy_from_slice(&(-1_i32).to_ne_bytes());
        control.storage.bytes[20..24].copy_from_slice(&1_u32.to_ne_bytes());
        control.storage.bytes[24..28].copy_from_slice(&2_u32.to_ne_bytes());
        unsafe {
            control
                .storage
                .bytes
                .as_mut_ptr()
                .add(32)
                .cast::<c::cmsghdr>()
                .write_unaligned(process_header);
        }
        let raw = owned.into_raw_fd();
        control.storage.bytes[48..52].copy_from_slice(&raw.to_ne_bytes());
        control.initialized = 56;
        assert!(matches!(
            decode_packet(1, ReturnFlags::empty(), &mut control),
            Err(RecvPidfdError::MalformedCredentials)
        ));
        drop(control);
        closed(peer);
    }

    #[test]
    fn raw_credentials_never_form_an_invalid_nonzero_pid() {
        assert_eq!(
            credentials(RawUCred {
                pid: 0,
                uid: 1,
                gid: 2
            })
            .unwrap()
            .process,
            KernelPidVisibility::NotVisible
        );
        assert_eq!(
            credentials(RawUCred {
                pid: 7,
                uid: 1,
                gid: 2
            })
            .unwrap()
            .process,
            KernelPidVisibility::Visible(NonZeroU32::new(7).unwrap())
        );
        for raw in [
            RawUCred {
                pid: -1,
                uid: 1,
                gid: 2,
            },
            RawUCred {
                pid: i32::MIN,
                uid: 1,
                gid: 2,
            },
            RawUCred {
                pid: 1,
                uid: u32::MAX,
                gid: 2,
            },
            RawUCred {
                pid: 1,
                uid: 1,
                gid: u32::MAX,
            },
        ] {
            assert_eq!(credentials(raw), Err(RecvPidfdError::MalformedCredentials));
        }
    }

    #[test]
    fn valid_zero_credential_data_keeps_one_owned_descriptor() {
        const CASE: &str =
            "net::send_recv::pidfd::tests::valid_zero_credential_data_keeps_one_owned_descriptor";
        if !retained_case_child(CASE, false) {
            return;
        }
        let (owned, peer) = endpoint();
        let mut control = KernelPidfdControl::new();
        owned_record(&mut control, SCM_PIDFD, owned);
        credential_record(&mut control, 0);
        let packet = decode_packet(1, ReturnFlags::empty(), &mut control).unwrap();
        assert_eq!(packet.credentials.process, KernelPidVisibility::NotVisible);
        drop(control);
        drop(packet);
        closed(peer);
    }

    #[test]
    fn error_and_early_drop_close_all_known_descriptors() {
        const CASE: &str =
            "net::send_recv::pidfd::tests::error_and_early_drop_close_all_known_descriptors";
        if !retained_case_child(CASE, false) {
            return;
        }
        for flags in [
            ReturnFlags::empty(),
            ReturnFlags::TRUNC,
            ReturnFlags::CTRUNC,
        ] {
            let (first, first_peer) = endpoint();
            let (second, second_peer) = endpoint();
            let mut control = KernelPidfdControl::new();
            owned_record(&mut control, SCM_PIDFD, first);
            owned_record(&mut control, SCM_RIGHTS, second);
            credential_record(&mut control, 1);
            assert!(decode_packet(1, flags, &mut control).is_err());
            drop(control);
            closed(first_peer);
            closed(second_peer);
        }
        let (owned, peer) = endpoint();
        let mut control = KernelPidfdControl::new();
        owned_record(&mut control, SCM_PIDFD, owned);
        drop(control);
        closed(peer);
    }

    #[test]
    fn negative_payloads_duplicates_and_malformed_credentials_clean_up() {
        const CASE: &str = "net::send_recv::pidfd::tests::negative_payloads_duplicates_and_malformed_credentials_clean_up";
        if !retained_case_child(CASE, false) {
            return;
        }
        for raw in [-1_i32, -3, i32::MIN] {
            let (rights, peer) = endpoint();
            let mut control = KernelPidfdControl::new();
            // SAFETY: Negative errno data does not transfer any descriptor.
            unsafe {
                record(&mut control, SCM_PIDFD, &raw.to_ne_bytes());
            }
            owned_record(&mut control, SCM_RIGHTS, rights);
            credential_record(&mut control, 1);
            let result = decode_packet(1, ReturnFlags::empty(), &mut control);
            assert!(matches!(
                result,
                Err(RecvPidfdError::SenderUnavailable(_)) | Err(RecvPidfdError::MalformedAncillary)
            ));
            drop(control);
            closed(peer);
        }
        let (first, first_peer) = endpoint();
        let (second, second_peer) = endpoint();
        let mut control = KernelPidfdControl::new();
        owned_record(&mut control, SCM_PIDFD, first);
        owned_record(&mut control, SCM_PIDFD, second);
        credential_record(&mut control, 1);
        assert!(matches!(
            decode_packet(1, ReturnFlags::empty(), &mut control),
            Err(RecvPidfdError::DuplicateProcess)
        ));
        drop(control);
        closed(first_peer);
        closed(second_peer);

        for malformed in [false, true] {
            let (owned, peer) = endpoint();
            let mut control = KernelPidfdControl::new();
            owned_record(&mut control, SCM_PIDFD, owned);
            if malformed {
                // SAFETY: A malformed integer-data payload owns no FD.
                unsafe {
                    record(&mut control, SCM_CREDENTIALS, &[0; 3]);
                }
            } else {
                credential_record(&mut control, 1);
                credential_record(&mut control, 1);
            }
            assert!(decode_packet(1, ReturnFlags::empty(), &mut control).is_err());
            drop(control);
            closed(peer);
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum PassPidfdSupport {
        Supported,
        Unsupported,
    }

    fn passpidfd_support(result: io::Result<()>) -> io::Result<PassPidfdSupport> {
        match result {
            Ok(()) => Ok(PassPidfdSupport::Supported),
            Err(io::Errno::NOPROTOOPT) => Ok(PassPidfdSupport::Unsupported),
            Err(error) => Err(error),
        }
    }

    #[test]
    fn unsupported_capability_is_only_noprotoopt() {
        assert_eq!(passpidfd_support(Ok(())), Ok(PassPidfdSupport::Supported));
        assert_eq!(
            passpidfd_support(Err(io::Errno::NOPROTOOPT)),
            Ok(PassPidfdSupport::Unsupported)
        );
        for error in [io::Errno::PERM, io::Errno::INVAL, io::Errno::NOSYS] {
            assert_eq!(passpidfd_support(Err(error)), Err(error));
        }
    }

    // A missing socket option is the only unsupported result. Unexpected
    // setup/getter errors and failures after successful setup still fail.
    fn sockets() -> Option<(OwnedFd, OwnedFd)> {
        let (sender, receiver) = crate::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&receiver, true).unwrap();
        if passpidfd_support(sockopt::set_socket_passpidfd(&receiver, true)).unwrap()
            == PassPidfdSupport::Unsupported
        {
            return None;
        }
        assert!(sockopt::socket_passpidfd(&receiver).unwrap());
        Some((sender, receiver))
    }

    // Stable libtest has no dynamic ignored result. A runtime-unsupported
    // return is not a kernel PASS: qualification must inspect these markers,
    // not infer native coverage from libtest's aggregate `ok` count.
    fn kernel_outcome(case: &str, outcome: &str) {
        use std::io::Write;
        // Write directly so ordinary libtest capture cannot hide unsupported
        // capability behind its aggregate `ok` result.
        writeln!(
            std::io::stderr().lock(),
            "RUSTIX_PIDFD_KERNEL {case} {outcome}"
        )
        .unwrap();
    }

    fn sockets_for_case(case: &str) -> Option<(OwnedFd, OwnedFd)> {
        let sockets = sockets();
        if sockets.is_none() {
            kernel_outcome(case, "UNSUPPORTED SO_PASSPIDFD NOPROTOOPT");
        }
        sockets
    }

    const UNSUPPORTED_FIXTURE_EXIT: i32 = 77;

    fn unsupported_fixture(fixture: &str) -> ! {
        use std::io::Write;
        writeln!(
            std::io::stderr().lock(),
            "RUSTIX_PIDFD_FIXTURE {fixture} UNSUPPORTED SO_PASSPIDFD NOPROTOOPT"
        )
        .unwrap();
        std::process::exit(UNSUPPORTED_FIXTURE_EXIT);
    }

    fn send_rights(sender: &OwnedFd, rights: &OwnedFd, payload: &[u8]) {
        let mut space = [MaybeUninit::uninit(); crate::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        let fds = [rights.as_fd()];
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        crate::net::sendmsg(
            sender,
            &[io::IoSlice::new(payload)],
            &mut control,
            SendFlags::empty(),
        )
        .unwrap();
    }

    #[test]
    fn actual_kernel_packet_is_owned_and_cloexec() {
        const CASE: &str =
            "net::send_recv::pidfd::tests::actual_kernel_packet_is_owned_and_cloexec";
        if !retained_case_child(CASE, true) {
            return;
        }
        let case = "actual_kernel_packet_is_owned_and_cloexec";
        let Some((sender, receiver)) = sockets_for_case(case) else {
            unsupported_fixture(case);
        };
        crate::net::send(&sender, b"x", SendFlags::empty()).unwrap();
        let mut byte = [0];
        let packet = recv_pidfd_packet(&receiver, &mut [IoSliceMut::new(&mut byte)]).unwrap();
        assert_eq!(packet.bytes, 1);
        assert_eq!(byte, *b"x");
        assert_eq!(
            packet.credentials.process,
            KernelPidVisibility::Visible(NonZeroU32::new(std::process::id()).unwrap())
        );
        assert!(io::fcntl_getfd(&packet.process)
            .unwrap()
            .contains(io::FdFlags::CLOEXEC));
        kernel_outcome(case, "PASS");
    }

    #[test]
    fn actual_unexpected_rights_and_payload_truncation_close_received_rights() {
        const CASE: &str = "net::send_recv::pidfd::tests::actual_unexpected_rights_and_payload_truncation_close_received_rights";
        if !retained_case_child(CASE, true) {
            return;
        }
        let case = "actual_unexpected_rights_and_payload_truncation_close_received_rights";
        let Some(probe) = sockets_for_case(case) else {
            unsupported_fixture(case);
        };
        drop(probe);
        for payload in [&b"x"[..], &b"too-long"[..]] {
            let (sender, receiver) = sockets().expect("SO_PASSPIDFD support changed after probe");
            let (rights, peer) = endpoint();
            send_rights(&sender, &rights, payload);
            drop(rights);
            let mut byte = [0];
            assert!(recv_pidfd_packet(&receiver, &mut [IoSliceMut::new(&mut byte)]).is_err());
            closed(peer);
        }
        kernel_outcome(case, "PASS");
    }

    #[test]
    fn actual_ancillary_truncation_closes_already_delivered_rights() {
        const CASE: &str = "net::send_recv::pidfd::tests::actual_ancillary_truncation_closes_already_delivered_rights";
        if !retained_case_child(CASE, true) {
            return;
        }
        let case = "actual_ancillary_truncation_closes_already_delivered_rights";
        let Some((sender, receiver)) = sockets_for_case(case) else {
            unsupported_fixture(case);
        };
        let (rights, peer) = endpoint();
        send_rights(&sender, &rights, b"x");
        drop(rights);
        let mut control = KernelPidfdControl::new();
        control.capacity_limit = crate::cmsg_space!(ScmCredentials(1), ScmRights(1));
        let mut byte = [0];
        let (bytes, flags) = backend::net::syscalls::recvmsg_pidfd(
            receiver.as_fd(),
            &mut [IoSliceMut::new(&mut byte)],
            &mut control,
            RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
        )
        .unwrap();
        assert!(flags.contains(ReturnFlags::CTRUNC));
        assert!(matches!(
            decode_packet(bytes, flags, &mut control),
            Err(RecvPidfdError::Truncated)
        ));
        drop(control);
        closed(peer);
        kernel_outcome(case, "PASS");
    }

    fn isolated_fixture(case: &str, variable: &str) -> std::process::ExitStatus {
        use std::process::Stdio;
        use std::time::{Duration, Instant};
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                }
                let _ = self.0.wait();
            }
        }
        let mut child = Child(
            reexec_test_command()
                .unwrap()
                .args([
                    "--exact",
                    case,
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(variable, "1")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "fixture child did not close");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn kernel_fixture(case: &str, fixture: &str, variable: &str) {
        let status = isolated_fixture(fixture, variable);
        if status.code() == Some(UNSUPPORTED_FIXTURE_EXIT) {
            kernel_outcome(case, "UNSUPPORTED SO_PASSPIDFD NOPROTOOPT");
        } else {
            assert!(status.success(), "kernel fixture failed: {status}");
            kernel_outcome(case, "PASS");
        }
    }

    #[test]
    fn actual_descriptor_zero_is_distinct_from_credential_pid_zero() {
        kernel_fixture(
            "actual_descriptor_zero_is_distinct_from_credential_pid_zero",
            "net::send_recv::pidfd::tests::descriptor_zero_child",
            "RUSTIX_PIDFD_DESCRIPTOR_ZERO_CHILD",
        );
    }

    #[test]
    #[ignore = "owned subprocess fixture; invoked only by actual_descriptor_zero test"]
    fn descriptor_zero_child() {
        assert_eq!(
            std::env::var("RUSTIX_PIDFD_DESCRIPTOR_ZERO_CHILD").unwrap(),
            "1"
        );
        let Some((sender, receiver)) = sockets() else {
            unsupported_fixture("descriptor_zero_child");
        };
        crate::net::send(&sender, b"x", SendFlags::empty()).unwrap();
        // SAFETY: This isolated, single-case child received an owned /dev/null
        // stdin from its parent. No other case or caller owns descriptor zero.
        assert_eq!(unsafe { libc::close(0) }, 0);
        let mut byte = [0];
        let packet = recv_pidfd_packet(&receiver, &mut [IoSliceMut::new(&mut byte)]).unwrap();
        assert_eq!(packet.process.as_raw_fd(), 0);
        assert!(matches!(
            packet.credentials.process,
            KernelPidVisibility::Visible(_)
        ));
        drop(packet);
    }

    // Synthetic non-descriptor DATA may contain a number equal to an existing
    // borrowed FD. It must never be mistaken for ownership of that FD.
    unsafe fn non_descriptor_record(
        control: &mut KernelPidfdControl,
        level: i32,
        kind: i32,
        payload: &[u8],
    ) {
        assert!(level != SOL_SOCKET || (kind != SCM_PIDFD && kind != SCM_RIGHTS));
        let offset = control.initialized;
        let header_length = unsafe { c::CMSG_LEN(0) } as usize;
        let length = unsafe { c::CMSG_LEN(payload.len() as _) } as usize;
        let end = offset + unsafe { c::CMSG_SPACE(payload.len() as _) } as usize;
        assert!(end <= control.capacity());
        // SAFETY: Zero-valid integer C storage, including backend padding.
        let mut header: c::cmsghdr = unsafe { core::mem::zeroed() };
        header.cmsg_len = length as _;
        header.cmsg_level = level as _;
        header.cmsg_type = kind as _;
        unsafe {
            control
                .storage
                .bytes
                .as_mut_ptr()
                .add(offset)
                .cast::<c::cmsghdr>()
                .write_unaligned(header);
        }
        control.storage.bytes[offset + header_length..offset + length].copy_from_slice(payload);
        control.initialized = end;
    }

    fn synthetic_failure_controls_once() {
        let mut control = KernelPidfdControl::new();
        credential_record(&mut control, 1);
        assert!(matches!(
            decode_packet(1, ReturnFlags::empty(), &mut control),
            Err(RecvPidfdError::MissingProcess)
        ));
        drop(control);

        let (owned, peer) = endpoint();
        let mut control = KernelPidfdControl::new();
        owned_record(&mut control, SCM_PIDFD, owned);
        assert!(matches!(
            decode_packet(1, ReturnFlags::empty(), &mut control),
            Err(RecvPidfdError::MissingCredentials)
        ));
        drop(control);
        closed(peer);

        for (level, kind) in [(SOL_SOCKET + 1, SCM_PIDFD), (SOL_SOCKET, 0x7fff)] {
            let (borrowed, mut borrowed_peer) = endpoint();
            let (installed, installed_peer) = endpoint();
            let mut control = KernelPidfdControl::new();
            // SAFETY: The unadmitted header owns no descriptor. Its integer is
            // DATA; borrowed remains owned by this test throughout the probe.
            unsafe {
                non_descriptor_record(
                    &mut control,
                    level,
                    kind,
                    &borrowed.as_raw_fd().to_ne_bytes(),
                );
            }
            owned_record(&mut control, SCM_PIDFD, installed);
            credential_record(&mut control, 1);
            assert!(matches!(
                decode_packet(1, ReturnFlags::empty(), &mut control),
                Err(RecvPidfdError::UnexpectedAncillary)
            ));
            drop(control);
            closed(installed_peer);
            let mut byte = [0];
            assert!(
                matches!(borrowed_peer.read(&mut byte),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
                "unknown DATA closed a borrowed descriptor"
            );
            drop(borrowed);
            closed(borrowed_peer);
        }

        let (owned, peer) = endpoint();
        let mut control = KernelPidfdControl::new();
        let mut payload = [0; 5];
        assert!(unsafe { c::CMSG_SPACE(5) } as usize <= control.capacity());
        payload[..4].copy_from_slice(&owned.into_raw_fd().to_ne_bytes());
        // SAFETY: One uniquely owned installed-descriptor slot, plus a
        // synthetic extra byte. Outer framing remains valid for cleanup.
        unsafe {
            record(&mut control, SCM_PIDFD, &payload);
        }
        credential_record(&mut control, 1);
        assert!(matches!(
            decode_packet(1, ReturnFlags::empty(), &mut control),
            Err(RecvPidfdError::MalformedAncillary)
        ));
        drop(control);
        closed(peer);

        // Run only in the isolated child below: intentionally removing this
        // descriptor's CLOEXEC must not race another test's process spawn.
        let (owned, peer) = endpoint();
        io::fcntl_setfd(&owned, io::FdFlags::empty()).unwrap();
        let mut control = KernelPidfdControl::new();
        owned_record(&mut control, SCM_PIDFD, owned);
        credential_record(&mut control, 1);
        assert!(matches!(
            decode_packet(1, ReturnFlags::empty(), &mut control),
            Err(RecvPidfdError::DescriptorNotCloexec)
        ));
        drop(control);
        closed(peer);
    }

    fn actual_borrowed_socket_and_packet_cleanup_once() {
        let (sender, receiver) = sockets().expect("SO_PASSPIDFD support changed after probe");
        let (rights, peer) = endpoint();
        send_rights(&sender, &rights, b"x");
        drop(rights);
        let mut byte = [0];
        assert!(matches!(
            recv_pidfd_packet(&receiver, &mut [IoSliceMut::new(&mut byte)]),
            Err(RecvPidfdError::UnexpectedAncillary)
        ));
        closed(peer);
        // This probes borrowed socket ownership only, not an authority retry.
        // The failed packet was consumed; a new plain packet remains readable.
        crate::net::send(&sender, b"y", SendFlags::empty()).unwrap();
        let packet = recv_pidfd_packet(&receiver, &mut [IoSliceMut::new(&mut byte)]).unwrap();
        assert_eq!(byte, *b"y");
        drop(packet);
        assert_eq!(
            sockopt::socket_type(&receiver).unwrap(),
            SocketType::SEQPACKET
        );
        assert_eq!(
            sockopt::socket_type(&sender).unwrap(),
            SocketType::SEQPACKET
        );
    }

    #[test]
    fn isolated_synthetic_failure_controls_and_repeated_descriptor_census() {
        let status = isolated_fixture(
            "net::send_recv::pidfd::tests::synthetic_failure_controls_child",
            "RUSTIX_PIDFD_SYNTHETIC_FAILURE_CONTROLS_CHILD",
        );
        assert!(status.success(), "synthetic fixture failed: {status}");
    }

    #[test]
    fn actual_isolated_socket_cleanup_and_repeated_descriptor_census() {
        kernel_fixture(
            "actual_isolated_socket_cleanup_and_repeated_descriptor_census",
            "net::send_recv::pidfd::tests::kernel_cleanup_child",
            "RUSTIX_PIDFD_KERNEL_CLEANUP_CHILD",
        );
    }

    #[test]
    #[ignore = "owned isolated fixture; invoked only by synthetic failure-control census test"]
    fn synthetic_failure_controls_child() {
        assert_eq!(
            std::env::var("RUSTIX_PIDFD_SYNTHETIC_FAILURE_CONTROLS_CHILD").unwrap(),
            "1"
        );
        let census = || {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .collect::<std::io::Result<Vec<_>>>()
                .unwrap()
                .len()
        };
        // Warm up library/kernel paths before comparing the descriptor census.
        synthetic_failure_controls_once();
        let before = census();
        for _ in 0..64 {
            synthetic_failure_controls_once();
        }
        assert_eq!(
            census(),
            before,
            "repeated receive/refusal leaked descriptors"
        );
    }

    #[test]
    #[ignore = "owned isolated fixture; invoked only by actual kernel cleanup census test"]
    fn kernel_cleanup_child() {
        assert_eq!(
            std::env::var("RUSTIX_PIDFD_KERNEL_CLEANUP_CHILD").unwrap(),
            "1"
        );
        let Some(probe) = sockets() else {
            unsupported_fixture("kernel_cleanup_child");
        };
        drop(probe);
        let census = || {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .collect::<std::io::Result<Vec<_>>>()
                .unwrap()
                .len()
        };
        // Preserve the original interleaved synthetic/kernel reuse controls
        // when supported. Synthetic-only coverage also runs independently.
        synthetic_failure_controls_once();
        actual_borrowed_socket_and_packet_cleanup_once();
        let before = census();
        for _ in 0..64 {
            synthetic_failure_controls_once();
            actual_borrowed_socket_and_packet_cleanup_once();
        }
        assert_eq!(
            census(),
            before,
            "repeated kernel receive/refusal leaked descriptors"
        );
    }

    mod rights {
        use super::*;

        pub(super) fn owned_rights(control: &mut KernelPidfdControl, descriptors: Vec<OwnedFd>) {
            let length = descriptors.len() * size_of::<i32>();
            // SAFETY: Only bounded integer-length ABI space is computed.
            let space = unsafe { c::CMSG_SPACE(length as _) } as usize;
            assert!(control.initialized + space <= control.capacity());
            let bytes = descriptors
                .into_iter()
                .flat_map(|fd| fd.into_raw_fd().to_ne_bytes())
                .collect::<Vec<_>>();
            // SAFETY: Every nonnegative descriptor in this complete record is
            // uniquely transferred into the existing control guard.
            unsafe { record(control, SCM_RIGHTS, &bytes) };
        }

        #[test]
        fn synthetic_mixed_order_keeps_exact_owned_count_and_unavailable_pid() {
            const CASE: &str = "net::send_recv::pidfd::tests::rights::synthetic_mixed_order_keeps_exact_owned_count_and_unavailable_pid";
            if !retained_case_child(CASE, false) {
                return;
            }
            for expected in [PidfdRightsCount::One, PidfdRightsCount::Two] {
                for order in [
                    [0, 1, 2],
                    [0, 2, 1],
                    [1, 0, 2],
                    [1, 2, 0],
                    [2, 0, 1],
                    [2, 1, 0],
                ] {
                    let (process, process_peer) = endpoint();
                    let mut process = Some(process);
                    let mut peers = vec![process_peer];
                    let descriptors = (0..expected.count())
                        .map(|_| {
                            let (fd, peer) = endpoint();
                            peers.push(peer);
                            fd
                        })
                        .collect::<Vec<_>>();
                    let mut descriptors = Some(descriptors);
                    let mut control = KernelPidfdControl::new();
                    for item in order {
                        match item {
                            0 => owned_record(&mut control, SCM_PIDFD, process.take().unwrap()),
                            1 => credential_record(&mut control, 0),
                            2 => owned_rights(&mut control, descriptors.take().unwrap()),
                            _ => unreachable!(),
                        }
                    }
                    let packet =
                        decode_rights_packet(1, ReturnFlags::empty(), &mut control, expected)
                            .unwrap();
                    assert_eq!(
                        packet.packet.credentials.process,
                        KernelPidVisibility::NotVisible
                    );
                    let handles: &[OwnedFd] = match &packet.rights {
                        ReceivedPidfdRights::One(fd) => core::slice::from_ref(fd),
                        ReceivedPidfdRights::Two(fds) => fds,
                    };
                    assert_eq!(handles.len(), expected.count());
                    assert!(handles
                        .iter()
                        .all(|fd| io::fcntl_getfd(fd).unwrap().contains(io::FdFlags::CLOEXEC)));
                    drop(control);
                    for peer in &mut peers {
                        assert_eq!(
                            peer.read(&mut [0]).unwrap_err().kind(),
                            std::io::ErrorKind::WouldBlock
                        );
                    }
                    drop(packet);
                    for peer in peers {
                        closed(peer);
                    }
                }
            }
        }

        fn synthetic_refusals_once() {
            for case in 0..13 {
                let (process, process_peer) = endpoint();
                let mut peers = vec![process_peer];
                let mut control = KernelPidfdControl::new();
                if case == 12 {
                    io::fcntl_setfd(&process, io::FdFlags::empty()).unwrap();
                }
                if case == 0 {
                    drop(process);
                } else {
                    owned_record(&mut control, SCM_PIDFD, process);
                }
                if case != 1 {
                    credential_record(&mut control, if case == 2 { -1 } else { 1 });
                }
                let count = if case == 3 {
                    0
                } else if case == 4 {
                    1
                } else if case == 5 {
                    3
                } else {
                    2
                };
                let descriptors = (0..count)
                    .map(|_| {
                        let (fd, peer) = endpoint();
                        peers.push(peer);
                        if case == 6 {
                            io::fcntl_setfd(&fd, io::FdFlags::empty()).unwrap();
                        }
                        fd
                    })
                    .collect::<Vec<_>>();
                if count != 0 {
                    owned_rights(&mut control, descriptors);
                }
                if case == 7 {
                    let (extra, peer) = endpoint();
                    peers.push(peer);
                    owned_rights(&mut control, vec![extra]);
                }
                if case == 8 {
                    credential_record(&mut control, 1);
                }
                if case == 9 {
                    let (extra, peer) = endpoint();
                    peers.push(peer);
                    owned_record(&mut control, SCM_PIDFD, extra);
                }
                let flags = if case == 10 {
                    ReturnFlags::TRUNC
                } else if case == 11 {
                    ReturnFlags::CTRUNC
                } else {
                    ReturnFlags::empty()
                };
                assert!(
                    decode_rights_packet(1, flags, &mut control, PidfdRightsCount::Two).is_err(),
                    "case {case}"
                );
                drop(control);
                for peer in peers {
                    closed(peer);
                }
            }
            // Exact successful rights are still unadmitted on the ORIGINAL API.
            let (process, peer) = endpoint();
            let (right, right_peer) = endpoint();
            let mut control = KernelPidfdControl::new();
            owned_record(&mut control, SCM_PIDFD, process);
            credential_record(&mut control, 1);
            owned_rights(&mut control, vec![right]);
            assert!(matches!(
                decode_packet(1, ReturnFlags::empty(), &mut control),
                Err(RecvPidfdError::UnexpectedAncillary)
            ));
            drop(control);
            closed(peer);
            closed(right_peer);
        }

        #[test]
        fn synthetic_refusals_close_all_descriptors_and_strict_receiver_stays_strict() {
            const CASE: &str = "net::send_recv::pidfd::tests::rights::synthetic_refusals_close_all_descriptors_and_strict_receiver_stays_strict";
            if !retained_case_child(CASE, false) {
                return;
            }
            synthetic_refusals_once();
        }

        #[test]
        fn malformed_rights_unknown_controls_and_empty_packets_refuse_and_close() {
            const CASE: &str = "net::send_recv::pidfd::tests::rights::malformed_rights_unknown_controls_and_empty_packets_refuse_and_close";
            if !retained_case_child(CASE, false) {
                return;
            }
            for case in 0..3 {
                let (process, peer) = endpoint();
                let (right, right_peer) = endpoint();
                let mut control = KernelPidfdControl::new();
                owned_record(&mut control, SCM_PIDFD, process);
                credential_record(&mut control, 1);
                let raw = right.into_raw_fd();
                let mut payload = raw.to_ne_bytes().to_vec();
                if case == 0 {
                    payload.push(0);
                }
                // SAFETY: The complete recognized FD is uniquely transferred;
                // any trailing byte is malformed data, not another descriptor.
                unsafe {
                    record(&mut control, SCM_RIGHTS, &payload);
                }
                if case == 1 {
                    // SAFETY: This unknown control carries no descriptor.
                    unsafe {
                        record(&mut control, 0x7fff, &[]);
                    }
                }
                assert!(decode_rights_packet(
                    if case == 2 { 0 } else { 1 },
                    ReturnFlags::empty(),
                    &mut control,
                    PidfdRightsCount::One
                )
                .is_err());
                drop(control);
                closed(peer);
                closed(right_peer);
            }
        }

        pub(super) fn send_many(sender: &OwnedFd, rights: &[OwnedFd], payload: &[u8]) {
            // Test-only finite maximum: the four-right courier's one-extra
            // negative must reach the receiver even on 32-bit CMSG alignment.
            assert!(rights.len() <= 5);
            let mut space = [MaybeUninit::uninit(); crate::cmsg_space!(ScmRights(5))];
            let mut control = SendAncillaryBuffer::new(&mut space);
            let borrowed = rights.iter().map(AsFd::as_fd).collect::<Vec<_>>();
            assert!(control.push(SendAncillaryMessage::ScmRights(&borrowed)));
            assert_eq!(
                crate::net::sendmsg(
                    sender,
                    &[io::IoSlice::new(payload)],
                    &mut control,
                    SendFlags::empty()
                )
                .unwrap(),
                payload.len()
            );
        }

        #[test]
        fn borrowed_socket_profile_and_empty_destination_refuse_without_closing_socket() {
            const CASE: &str = "net::send_recv::pidfd::tests::rights::borrowed_socket_profile_and_empty_destination_refuse_without_closing_socket";
            if !retained_case_child(CASE, false) {
                return;
            }
            let (stream, peer) = UnixStream::pair().unwrap();
            let mut bytes = [0];
            assert!(matches!(
                recv_pidfd_rights_packet(
                    &stream,
                    &mut [IoSliceMut::new(&mut bytes)],
                    PidfdRightsCount::One
                ),
                Err(RecvPidfdError::SocketProfile)
            ));
            assert_eq!(sockopt::socket_type(&stream).unwrap(), SocketType::STREAM);
            drop(peer);
            let (sender, receiver) = crate::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap();
            crate::net::send(&sender, b"q", SendFlags::empty()).unwrap();
            let mut empty = [];
            assert!(matches!(
                recv_pidfd_rights_packet(
                    &receiver,
                    &mut [IoSliceMut::new(&mut empty)],
                    PidfdRightsCount::One
                ),
                Err(RecvPidfdError::EmptyPayloadBuffer)
            ));
            assert!(matches!(
                recv_pidfd_packet(&receiver, &mut [IoSliceMut::new(&mut empty)]),
                Err(RecvPidfdError::EmptyPayloadBuffer)
            ));
            for profile in [
                PidfdReceiveProfile::NoRights,
                PidfdReceiveProfile::OneRight,
                PidfdReceiveProfile::TwoRights,
            ] {
                for no_iov in [false, true] {
                    let mut first = [];
                    let mut second = [];
                    let mut slices = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
                    let payload = if no_iov { &mut [][..] } else { &mut slices[..] };
                    let mut attempt = PidfdReceiveAttempt::new();
                    assert!(matches!(
                        attempt.receive_once(&receiver, payload, profile),
                        Err(RecvPidfdError::EmptyPayloadBuffer)
                    ));
                    assert!(attempt.take_validated_data().is_none());
                    assert!(matches!(
                        attempt.receive_once(
                            &receiver,
                            &mut [IoSliceMut::new(&mut bytes)],
                            profile
                        ),
                        Err(RecvPidfdError::AttemptSpent)
                    ));
                }
            }
            // Every zero-capacity refusal precedes the receive. No attempt
            // consumed this queued packet or closed the borrowed socket.
            let mut queued = [0];
            let (count, _) =
                crate::net::recv(&receiver, &mut queued[..], RecvFlags::DONTWAIT).unwrap();
            assert_eq!(count, 1);
            assert_eq!(queued, [b'q']);
            assert_eq!(
                sockopt::socket_type(&sender).unwrap(),
                SocketType::SEQPACKET
            );
            assert_eq!(
                sockopt::socket_type(&receiver).unwrap(),
                SocketType::SEQPACKET
            );
        }

        fn kernel_once() {
            for count in [PidfdRightsCount::One, PidfdRightsCount::Two] {
                let (sender, receiver) = sockets().expect("capability changed after probe");
                let mut byte = [0];
                assert!(matches!(
                    recv_pidfd_rights_packet(&receiver, &mut [IoSliceMut::new(&mut byte)], count),
                    Err(RecvPidfdError::Io(io::Errno::AGAIN))
                ));
                let mut peers = Vec::new();
                let rights = (0..count.count())
                    .map(|_| {
                        let (fd, peer) = endpoint();
                        peers.push(peer);
                        fd
                    })
                    .collect::<Vec<_>>();
                send_many(&sender, &rights, b"x");
                drop(rights);
                let packet =
                    recv_pidfd_rights_packet(&receiver, &mut [IoSliceMut::new(&mut byte)], count)
                        .unwrap();
                assert_eq!(byte, *b"x");
                assert_eq!(
                    packet.packet.credentials.process,
                    KernelPidVisibility::Visible(NonZeroU32::new(std::process::id()).unwrap())
                );
                let descriptors: &[OwnedFd] = match &packet.rights {
                    ReceivedPidfdRights::One(fd) => core::slice::from_ref(fd),
                    ReceivedPidfdRights::Two(fds) => fds,
                };
                assert_eq!(descriptors.len(), count.count());
                assert!(io::fcntl_getfd(&packet.packet.process)
                    .unwrap()
                    .contains(io::FdFlags::CLOEXEC));
                assert!(descriptors
                    .iter()
                    .all(|fd| io::fcntl_getfd(fd).unwrap().contains(io::FdFlags::CLOEXEC)));
                drop(packet);
                for peer in peers {
                    closed(peer);
                }
            }
            for (count, payload) in [(1, &b"x"[..]), (3, &b"x"[..]), (2, &b"too-long"[..])] {
                let (sender, receiver) = sockets().expect("capability changed after probe");
                let mut peers = Vec::new();
                let rights = (0..count)
                    .map(|_| {
                        let (fd, peer) = endpoint();
                        peers.push(peer);
                        fd
                    })
                    .collect::<Vec<_>>();
                send_many(&sender, &rights, payload);
                drop(rights);
                let mut byte = [0];
                assert!(recv_pidfd_rights_packet(
                    &receiver,
                    &mut [IoSliceMut::new(&mut byte)],
                    PidfdRightsCount::Two
                )
                .is_err());
                for peer in peers {
                    closed(peer);
                }
            }
            // Limit only the private test control storage to force a real
            // kernel ancillary truncation, including installed rights cleanup.
            let (sender, receiver) = sockets().expect("capability changed after probe");
            let (right, peer) = endpoint();
            send_many(&sender, &[right], b"x");
            let mut control = KernelPidfdControl::new();
            control.capacity_limit = crate::cmsg_space!(ScmCredentials(1), ScmRights(1));
            let mut byte = [0];
            let (bytes, flags) = backend::net::syscalls::recvmsg_pidfd(
                receiver.as_fd(),
                &mut [IoSliceMut::new(&mut byte)],
                &mut control,
                RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
            )
            .unwrap();
            assert!(flags.contains(ReturnFlags::CTRUNC));
            assert!(matches!(
                decode_rights_packet(bytes, flags, &mut control, PidfdRightsCount::One),
                Err(RecvPidfdError::Truncated)
            ));
            drop(control);
            closed(peer);

            let (sender, receiver) = sockets().expect("capability changed after probe");
            let (right, peer) = endpoint();
            send_many(&sender, &[right], b"x");
            let mut byte = [0];
            assert!(matches!(
                recv_pidfd_packet(&receiver, &mut [IoSliceMut::new(&mut byte)]),
                Err(RecvPidfdError::UnexpectedAncillary)
            ));
            closed(peer);
        }

        #[test]
        fn actual_owned_rights_and_refusal_cleanup_have_an_explicit_kernel_outcome() {
            kernel_fixture(
                "actual_owned_rights_and_refusal_cleanup_have_an_explicit_kernel_outcome",
                "net::send_recv::pidfd::tests::rights::kernel_rights_child",
                "RUSTIX_PIDFD_RIGHTS_CHILD",
            );
        }

        #[test]
        #[ignore = "isolated actual kernel fixture, invoked by the parent test"]
        fn kernel_rights_child() {
            assert_eq!(std::env::var("RUSTIX_PIDFD_RIGHTS_CHILD").unwrap(), "1");
            let Some(probe) = sockets() else {
                unsupported_fixture("kernel_rights_child");
            };
            drop(probe);
            let census = || {
                std::fs::read_dir("/proc/self/fd")
                    .unwrap()
                    .collect::<std::io::Result<Vec<_>>>()
                    .unwrap()
                    .len()
            };
            kernel_once();
            synthetic_refusals_once();
            let before = census();
            for _ in 0..32 {
                kernel_once();
                synthetic_refusals_once();
            }
            assert_eq!(
                census(),
                before,
                "rights-bearing receive/refusal leaked descriptors"
            );
        }

        #[test]
        fn actual_descriptor_zero_is_owned_in_the_separate_receiver() {
            kernel_fixture(
                "actual_descriptor_zero_is_owned_in_the_separate_receiver",
                "net::send_recv::pidfd::tests::rights::descriptor_zero_rights_child",
                "RUSTIX_PIDFD_RIGHTS_ZERO_CHILD",
            );
        }

        #[test]
        #[ignore = "isolated descriptor-zero fixture, invoked by the parent test"]
        fn descriptor_zero_rights_child() {
            assert_eq!(
                std::env::var("RUSTIX_PIDFD_RIGHTS_ZERO_CHILD").unwrap(),
                "1"
            );
            let Some((sender, receiver)) = sockets() else {
                unsupported_fixture("descriptor_zero_rights_child");
            };
            let (right, peer) = endpoint();
            send_many(&sender, &[right], b"x");
            // SAFETY: This isolated child has null stdin and retains no owner
            // for FD0. Only its own descriptor table is changed.
            assert_eq!(unsafe { libc::close(0) }, 0);
            let mut byte = [0];
            let packet = recv_pidfd_rights_packet(
                &receiver,
                &mut [IoSliceMut::new(&mut byte)],
                PidfdRightsCount::One,
            )
            .unwrap();
            let ReceivedPidfdRights::One(right) = packet.rights else {
                unreachable!()
            };
            assert!(packet.packet.process.as_raw_fd() == 0 || right.as_raw_fd() == 0);
            drop(right);
            drop(packet.packet);
            closed(peer);
        }
    }
}
