//! Independent std-only compiler diagnostic, NOT receiver qualification.
//! This owns no FD, packet, native owner, role or credential. ErrorShape only
//! mirrors the public enum's storage shape; it is NOT rustix::RecvPidfdError.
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
