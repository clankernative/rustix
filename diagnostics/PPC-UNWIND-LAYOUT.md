# Independent PowerPC std unwind diagnostic

This is a model/isolation experiment, not receiver or native qualification. It does
not link rustix, own a descriptor/packet, construct a role, or change an original
resource fixture. `ErrorShape` and `ErrnoShape` mirror storage shape only; they are
not the actual rustix error type or proof of an identical ABI. One direct loop
resembles the resource-free failing schedule, while generic schedules compare
unit, scalar Result and array return layouts. Every case requires all 24 visits,
six caught u8 unwinds, complete ordered progress and the exact singleton result.

The dedicated workflow compares Rust 1.65.0 and 1.100.0 at optimization levels 0
and 3 on the same target, sysroot and explicit QEMU runner. It binds source,
compiler/runner/sysroot and selected ELF. Each case executes once, with one
20-second diagnostic lifetime including cleanup. Parent stdio uses private,
size-limited regular files, not pipes; no pipe EOF or whole-OS ownership claim is
made. Only closed observations are uploaded. Default panic/backtrace behavior is
retained, including the original full-backtrace setting. Timeout, truncation,
unreaped child, changed/missing case or counters is failure, never a pass.

Original PowerPC failures remain required and unchanged regardless of any isolated
pass. No production error-layout workaround, compiler/pin change, skipped test,
new owner or acceptance follows from this experiment.
