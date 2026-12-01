//! Small independent unwind controls, never receiver/native qualification.
//! With rustix-source only the ordinary socket-pair factory uses rustix.
//! The caught body and all assertions are identical on std/upstream/current.
use std::io::Read;
use std::os::unix::{io::OwnedFd, net::UnixStream};
use std::panic::{catch_unwind, panic_any};

#[inline(never)]
fn maybe_panic(cut: u8) -> u8 {
    if cut == 3 {
        panic_any(73_u8);
    }
    cut
}

fn pair() -> (OwnedFd, UnixStream) {
    #[cfg(feature = "rustix-source")]
    {
        use rustix::net::{socketpair, AddressFamily, SocketFlags, SocketType};
        #[cfg(target_os = "linux")]
        let flags = SocketFlags::CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = SocketFlags::empty();
        let (held, peer) =
            socketpair(AddressFamily::UNIX, SocketType::STREAM, flags, None).unwrap();
        (held, UnixStream::from(peer))
    }
    #[cfg(not(feature = "rustix-source"))]
    {
        let (held, peer) = UnixStream::pair().unwrap();
        (held.into(), peer)
    }
}

fn finish(mut peer: UnixStream, held: OwnedFd) {
    peer.set_nonblocking(true).unwrap();
    for _ in 0..2 {
        assert_eq!(
            peer.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    drop(held);
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
}

#[test]
fn one_scalar_catch() {
    let result = catch_unwind(|| maybe_panic(3));
    assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
}

#[test]
fn four_scalar_catches() {
    let mut caught = 0;
    for cut in 0..4 {
        let result = catch_unwind(|| maybe_panic(cut));
        if cut == 3 {
            assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
            caught += 1;
        } else {
            assert_eq!(result.unwrap(), cut);
        }
    }
    assert_eq!(caught, 1);
}

#[test]
fn one_owned_pair_scalar_catch() {
    let (held, peer) = pair();
    let result = catch_unwind(|| maybe_panic(3));
    assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
    finish(peer, held);
}

#[test]
fn one_owned_pair_unit_catch() {
    let (held, peer) = pair();
    let result = catch_unwind(|| {
        maybe_panic(3);
    });
    assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
    finish(peer, held);
}

#[test]
fn four_owned_pair_scalar_catches() {
    let mut caught = 0;
    for cut in 0..4 {
        let (held, peer) = pair();
        let result = catch_unwind(|| maybe_panic(cut));
        if cut == 3 {
            assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
            caught += 1;
        } else {
            assert_eq!(result.unwrap(), cut);
        }
        finish(peer, held);
    }
    assert_eq!(caught, 1);
}
