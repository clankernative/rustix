//! Independent std-only compiler diagnostic, NOT receiver qualification.
//! The original eight controls own no FD; resource-shape controls own std sockets.
//! None receives a packet or constructs a native owner, role or credential.
//! ErrorShape models storage only, NOT rustix::RecvPidfdError or its actual ABI.
use std::fmt::Debug;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ErrnoShape(u16);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ErrorShape {
    AttemptSpent,
    Io(ErrnoShape),
    SocketProfile,
    EmptyPayloadBuffer,
    ClosedOrEmptyPacket,
    Truncated,
    MalformedAncillary,
    UnexpectedAncillary,
    MissingProcess,
    DuplicateProcess,
    SenderUnavailable(ErrnoShape),
    MissingCredentials,
    DuplicateCredentials,
    MalformedCredentials,
    DescriptorNotCloexec,
    RightsCountMismatch,
}

fn progress(iteration: u8, profile: u8, cut: u8, stage: u8) {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr().lock(),
        "STD_UNWIND_PROGRESS {iteration} {profile} {cut} {stage}"
    );
}

fn generic_schedule<R: Copy + Debug + Eq>(values: [R; 4]) {
    eprintln!(
        "STD_LAYOUT {} {}",
        std::mem::size_of::<R>(),
        std::mem::align_of::<R>()
    );
    let mut visits = 0_u8;
    let mut unwinds = 0_u8;
    for iteration in 0..2 {
        for profile in 0..3 {
            for cut in 0..4 {
                let checked = values[usize::from(cut)];
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    visits += 1;
                    progress(iteration, profile, cut, 0);
                    let result = checked;
                    progress(iteration, profile, cut, 1);
                    if cut == 3 {
                        std::panic::panic_any(73_u8);
                    }
                    result
                }));
                progress(iteration, profile, cut, 2);
                if cut == 3 {
                    assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
                    unwinds += 1;
                } else {
                    assert_eq!(result.unwrap(), checked);
                }
                progress(iteration, profile, cut, 3);
            }
        }
    }
    assert_eq!(visits, 24);
    assert_eq!(unwinds, 6);
    eprintln!("STD_UNWIND_DONE {visits} {unwinds}");
}

#[test]
fn direct_error_shape_result() {
    eprintln!(
        "STD_LAYOUT {} {}",
        std::mem::size_of::<Result<(), ErrorShape>>(),
        std::mem::align_of::<Result<(), ErrorShape>>()
    );
    let mut visits = 0_u8;
    let mut unwinds = 0_u8;
    for iteration in 0..2 {
        for profile in 0..3 {
            for cut in 0..4 {
                let checked: Result<(), ErrorShape> = match cut {
                    0 => Err(ErrorShape::Truncated),
                    1 if profile == 0 => Err(ErrorShape::UnexpectedAncillary),
                    1 => Err(ErrorShape::RightsCountMismatch),
                    2 => Err(ErrorShape::DescriptorNotCloexec),
                    _ => Ok(()),
                };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    visits += 1;
                    progress(iteration, profile, cut, 0);
                    let result = checked;
                    progress(iteration, profile, cut, 1);
                    if cut == 3 {
                        std::panic::panic_any(73_u8);
                    }
                    result
                }));
                progress(iteration, profile, cut, 2);
                if cut == 3 {
                    assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 73);
                    unwinds += 1;
                } else {
                    assert_eq!(result.unwrap(), checked);
                }
                progress(iteration, profile, cut, 3);
            }
        }
    }
    assert_eq!(visits, 24);
    assert_eq!(unwinds, 6);
    eprintln!("STD_UNWIND_DONE {visits} {unwinds}");
}

#[test]
fn generic_error_shape_result() {
    generic_schedule([
        Err(ErrorShape::Truncated),
        Err(ErrorShape::UnexpectedAncillary),
        Err(ErrorShape::DescriptorNotCloexec),
        Ok(()),
    ]);
}
#[test]
fn unit_return() {
    generic_schedule([(); 4]);
}
#[test]
fn result_u8_return() {
    generic_schedule([Err::<(), _>(1_u8), Err(2), Err(3), Ok(())]);
}
#[test]
fn result_u16_return() {
    generic_schedule([Err::<(), _>(1_u16), Err(2), Err(3), Ok(())]);
}
#[test]
fn result_u32_return() {
    generic_schedule([Err::<(), _>(1_u32), Err(2), Err(3), Ok(())]);
}
#[test]
fn four_byte_array_return() {
    generic_schedule([[0_u8; 4], [1; 4], [2; 4], [3; 4]]);
}
#[test]
fn eight_byte_array_return() {
    generic_schedule([[0_u8; 8], [1; 8], [2; 8], [3; 8]]);
}

// Independent safe-Rust shape probe. Real std sockets exercise outer lifetime,
// not PIDFD reception, a kernel control parser, native identity or authority.
#[test]
fn unit_return_with_outer_resources_and_phase() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[derive(Clone, Copy)]
    enum RightsShape {
        NoRights,
        One(usize),
        Two([usize; 2]),
    }
    #[derive(Clone, Copy)]
    struct ValidatedShape {
        bytes: usize,
        identity: [u32; 3],
        rights: RightsShape,
    }
    enum PhaseShape {
        Fresh,
        Refused,
        Validated(ValidatedShape),
    }
    struct ControlShape {
        bytes: [u8; 1024],
        phase: PhaseShape,
    }
    impl ControlShape {
        fn validate(&mut self, profile: u8, cut: u8) -> Result<(), ErrorShape> {
            self.phase = PhaseShape::Refused;
            if cut != 3 {
                return Err(match cut {
                    0 => ErrorShape::Truncated,
                    1 if profile == 0 => ErrorShape::UnexpectedAncillary,
                    1 => ErrorShape::RightsCountMismatch,
                    _ => ErrorShape::DescriptorNotCloexec,
                });
            }
            self.bytes[usize::from(profile)] = cut;
            self.phase = PhaseShape::Validated(ValidatedShape {
                bytes: 1,
                identity: [0, 1, 2],
                rights: match profile {
                    0 => RightsShape::NoRights,
                    1 => RightsShape::One(12),
                    _ => RightsShape::Two([12, 16]),
                },
            });
            Ok(())
        }
    }
    eprintln!(
        "STD_LAYOUT {} {}",
        std::mem::size_of::<ControlShape>(),
        std::mem::align_of::<ControlShape>()
    );
    let mut visits = 0_u8;
    let mut unwinds = 0_u8;
    for iteration in 0..2 {
        for profile in 0..3 {
            for cut in 0..4 {
                let mut control = ControlShape {
                    bytes: [0; 1024],
                    phase: PhaseShape::Fresh,
                };
                let mut kept = Vec::new();
                let mut peers = Vec::new();
                for _ in 0..=profile {
                    let (held, peer) = UnixStream::pair().unwrap();
                    peer.set_nonblocking(true).unwrap();
                    kept.push(held);
                    peers.push(peer);
                }
                let mut returned = None;
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    visits += 1;
                    progress(iteration, profile, cut, 0);
                    let result = control.validate(profile, cut);
                    progress(iteration, profile, cut, 1);
                    if cut == 3 {
                        std::panic::panic_any(73_u8);
                    }
                    returned = Some(result);
                }));
                progress(iteration, profile, cut, 2);
                if cut == 3 {
                    assert_eq!(*caught.unwrap_err().downcast::<u8>().unwrap(), 73);
                    assert!(returned.is_none());
                    let data = match control.phase {
                        PhaseShape::Validated(data) => data,
                        _ => panic!("wrong model phase"),
                    };
                    assert_eq!(data.bytes, 1);
                    assert_eq!(data.identity, [0, 1, 2]);
                    match (profile, data.rights) {
                        (0, RightsShape::NoRights) => {}
                        (1, RightsShape::One(value)) => assert_eq!(value, 12),
                        (2, RightsShape::Two(value)) => assert_eq!(value, [12, 16]),
                        _ => panic!("wrong model rights"),
                    }
                    assert_eq!(control.bytes[usize::from(profile)], 3);
                    unwinds += 1;
                } else {
                    caught.unwrap();
                    let expected = match cut {
                        0 => ErrorShape::Truncated,
                        1 if profile == 0 => ErrorShape::UnexpectedAncillary,
                        1 => ErrorShape::RightsCountMismatch,
                        _ => ErrorShape::DescriptorNotCloexec,
                    };
                    assert_eq!(returned.expect("normal model return"), Err(expected));
                }
                for peer in &mut peers {
                    assert_eq!(
                        peer.read(&mut [0]).unwrap_err().kind(),
                        std::io::ErrorKind::WouldBlock
                    );
                }
                drop(kept);
                for mut peer in peers {
                    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
                }
                progress(iteration, profile, cut, 3);
            }
        }
    }
    assert_eq!(visits, 24);
    assert_eq!(unwinds, 6);
    eprintln!("STD_UNWIND_DONE {visits} {unwinds}");
}

// A synchronous test-only call boundary; no changed work, hook or unwind policy.
#[inline(never)]
fn non_inlined_unit_catch<F: FnOnce() + std::panic::UnwindSafe>(
    operation: F,
) -> std::thread::Result<()> {
    std::panic::catch_unwind(operation)
}
// Independent safe-Rust shape probe. Real std sockets exercise outer lifetime,
// not PIDFD reception, a kernel control parser, native identity or authority.
#[test]
fn unit_return_noinline_with_outer_resources_and_phase() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[derive(Clone, Copy)]
    enum RightsShape {
        NoRights,
        One(usize),
        Two([usize; 2]),
    }
    #[derive(Clone, Copy)]
    struct ValidatedShape {
        bytes: usize,
        identity: [u32; 3],
        rights: RightsShape,
    }
    enum PhaseShape {
        Fresh,
        Refused,
        Validated(ValidatedShape),
    }
    struct ControlShape {
        bytes: [u8; 1024],
        phase: PhaseShape,
    }
    impl ControlShape {
        fn validate(&mut self, profile: u8, cut: u8) -> Result<(), ErrorShape> {
            self.phase = PhaseShape::Refused;
            if cut != 3 {
                return Err(match cut {
                    0 => ErrorShape::Truncated,
                    1 if profile == 0 => ErrorShape::UnexpectedAncillary,
                    1 => ErrorShape::RightsCountMismatch,
                    _ => ErrorShape::DescriptorNotCloexec,
                });
            }
            self.bytes[usize::from(profile)] = cut;
            self.phase = PhaseShape::Validated(ValidatedShape {
                bytes: 1,
                identity: [0, 1, 2],
                rights: match profile {
                    0 => RightsShape::NoRights,
                    1 => RightsShape::One(12),
                    _ => RightsShape::Two([12, 16]),
                },
            });
            Ok(())
        }
    }
    eprintln!(
        "STD_LAYOUT {} {}",
        std::mem::size_of::<ControlShape>(),
        std::mem::align_of::<ControlShape>()
    );
    let mut visits = 0_u8;
    let mut unwinds = 0_u8;
    for iteration in 0..2 {
        for profile in 0..3 {
            for cut in 0..4 {
                let mut control = ControlShape {
                    bytes: [0; 1024],
                    phase: PhaseShape::Fresh,
                };
                let mut kept = Vec::new();
                let mut peers = Vec::new();
                for _ in 0..=profile {
                    let (held, peer) = UnixStream::pair().unwrap();
                    peer.set_nonblocking(true).unwrap();
                    kept.push(held);
                    peers.push(peer);
                }
                let mut returned = None;
                let caught = non_inlined_unit_catch(std::panic::AssertUnwindSafe(|| {
                    visits += 1;
                    progress(iteration, profile, cut, 0);
                    let result = control.validate(profile, cut);
                    progress(iteration, profile, cut, 1);
                    if cut == 3 {
                        std::panic::panic_any(73_u8);
                    }
                    returned = Some(result);
                }));
                progress(iteration, profile, cut, 2);
                if cut == 3 {
                    assert_eq!(*caught.unwrap_err().downcast::<u8>().unwrap(), 73);
                    assert!(returned.is_none());
                    let data = match control.phase {
                        PhaseShape::Validated(data) => data,
                        _ => panic!("wrong model phase"),
                    };
                    assert_eq!(data.bytes, 1);
                    assert_eq!(data.identity, [0, 1, 2]);
                    match (profile, data.rights) {
                        (0, RightsShape::NoRights) => {}
                        (1, RightsShape::One(value)) => assert_eq!(value, 12),
                        (2, RightsShape::Two(value)) => assert_eq!(value, [12, 16]),
                        _ => panic!("wrong model rights"),
                    }
                    assert_eq!(control.bytes[usize::from(profile)], 3);
                    unwinds += 1;
                } else {
                    caught.unwrap();
                    let expected = match cut {
                        0 => ErrorShape::Truncated,
                        1 if profile == 0 => ErrorShape::UnexpectedAncillary,
                        1 => ErrorShape::RightsCountMismatch,
                        _ => ErrorShape::DescriptorNotCloexec,
                    };
                    assert_eq!(returned.expect("normal model return"), Err(expected));
                }
                for peer in &mut peers {
                    assert_eq!(
                        peer.read(&mut [0]).unwrap_err().kind(),
                        std::io::ErrorKind::WouldBlock
                    );
                }
                drop(kept);
                for mut peer in peers {
                    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
                }
                progress(iteration, profile, cut, 3);
            }
        }
    }
    assert_eq!(visits, 24);
    assert_eq!(unwinds, 6);
    eprintln!("STD_UNWIND_DONE {visits} {unwinds}");
}
// Independent safe-Rust shape probe. Real std sockets exercise outer lifetime,
// not PIDFD reception, a kernel control parser, native identity or authority.
#[test]
fn unit_return_boxed_with_outer_resources_and_phase() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    #[derive(Clone, Copy)]
    enum RightsShape {
        NoRights,
        One(usize),
        Two([usize; 2]),
    }
    #[derive(Clone, Copy)]
    struct ValidatedShape {
        bytes: usize,
        identity: [u32; 3],
        rights: RightsShape,
    }
    enum PhaseShape {
        Fresh,
        Refused,
        Validated(ValidatedShape),
    }
    struct ControlShape {
        bytes: [u8; 1024],
        phase: PhaseShape,
    }
    impl ControlShape {
        fn validate(&mut self, profile: u8, cut: u8) -> Result<(), ErrorShape> {
            self.phase = PhaseShape::Refused;
            if cut != 3 {
                return Err(match cut {
                    0 => ErrorShape::Truncated,
                    1 if profile == 0 => ErrorShape::UnexpectedAncillary,
                    1 => ErrorShape::RightsCountMismatch,
                    _ => ErrorShape::DescriptorNotCloexec,
                });
            }
            self.bytes[usize::from(profile)] = cut;
            self.phase = PhaseShape::Validated(ValidatedShape {
                bytes: 1,
                identity: [0, 1, 2],
                rights: match profile {
                    0 => RightsShape::NoRights,
                    1 => RightsShape::One(12),
                    _ => RightsShape::Two([12, 16]),
                },
            });
            Ok(())
        }
    }
    eprintln!(
        "STD_LAYOUT {} {}",
        std::mem::size_of::<ControlShape>(),
        std::mem::align_of::<ControlShape>()
    );
    let mut visits = 0_u8;
    let mut unwinds = 0_u8;
    for iteration in 0..2 {
        for profile in 0..3 {
            for cut in 0..4 {
                let mut control = Box::new(ControlShape {
                    bytes: [0; 1024],
                    phase: PhaseShape::Fresh,
                });
                let mut kept = Vec::new();
                let mut peers = Vec::new();
                for _ in 0..=profile {
                    let (held, peer) = UnixStream::pair().unwrap();
                    peer.set_nonblocking(true).unwrap();
                    kept.push(held);
                    peers.push(peer);
                }
                let mut returned = None;
                let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    visits += 1;
                    progress(iteration, profile, cut, 0);
                    let result = control.validate(profile, cut);
                    progress(iteration, profile, cut, 1);
                    if cut == 3 {
                        std::panic::panic_any(73_u8);
                    }
                    returned = Some(result);
                }));
                progress(iteration, profile, cut, 2);
                if cut == 3 {
                    assert_eq!(*caught.unwrap_err().downcast::<u8>().unwrap(), 73);
                    assert!(returned.is_none());
                    let data = match control.phase {
                        PhaseShape::Validated(data) => data,
                        _ => panic!("wrong model phase"),
                    };
                    assert_eq!(data.bytes, 1);
                    assert_eq!(data.identity, [0, 1, 2]);
                    match (profile, data.rights) {
                        (0, RightsShape::NoRights) => {}
                        (1, RightsShape::One(value)) => assert_eq!(value, 12),
                        (2, RightsShape::Two(value)) => assert_eq!(value, [12, 16]),
                        _ => panic!("wrong model rights"),
                    }
                    assert_eq!(control.bytes[usize::from(profile)], 3);
                    unwinds += 1;
                } else {
                    caught.unwrap();
                    let expected = match cut {
                        0 => ErrorShape::Truncated,
                        1 if profile == 0 => ErrorShape::UnexpectedAncillary,
                        1 => ErrorShape::RightsCountMismatch,
                        _ => ErrorShape::DescriptorNotCloexec,
                    };
                    assert_eq!(returned.expect("normal model return"), Err(expected));
                }
                for peer in &mut peers {
                    assert_eq!(
                        peer.read(&mut [0]).unwrap_err().kind(),
                        std::io::ErrorKind::WouldBlock
                    );
                }
                drop(kept);
                for mut peer in peers {
                    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
                }
                progress(iteration, profile, cut, 3);
            }
        }
    }
    assert_eq!(visits, 24);
    assert_eq!(unwinds, 6);
    eprintln!("STD_UNWIND_DONE {visits} {unwinds}");
}
