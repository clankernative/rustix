# Independent PowerPC std unwind diagnostic

This is a model/isolation experiment, not receiver or native qualification. It
does not link rustix, receive a packet, construct a native role, or alter a real
receiver fixture. Its original eight controls own no descriptor; the ninth owns
ordinary std socket pairs only. `ErrorShape` and `ErrnoShape` model storage shape;
they are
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

Original PowerPC source and failed results remain preserved regardless of any
isolated pass. Their receiver/resource obligations remain required under any
separately reviewed harness correction. No production error-layout workaround,
compiler/pin change, skipped test or native authority follows from this experiment.

A ninth independent control uses safe std UnixStream pairs held outside the
catch and a fixed-buffer/phase-state model whose actual result is produced
inside the unit-return callback. It keeps the 24 visits, six u8 unwinds and 96 progress
marks, probes retained sockets before disposal and EOF afterwards. This is NOT
KernelPidfdControl, its ABI/parser, or proof of received PIDFD resource custody.
The original eight model functions remain byte-identical; their failed Rust 1.65 optimization-3
observations remain preserved. No actual receiver or original failure is fixed.

The tenth control repeats that same safe resource/phase schedule across one
synchronous `#[inline(never)]` unit-catch helper. It compares call-boundary shape
only; no hook, work, panic policy, capture, receiver or native guarantee changes.
It cannot establish a general workaround or substitute for actual qualification.

The eleventh control changes only the safe control model's residence to a Box
allocated before the same catch. The held object, call, checks, panics and socket
probes stay the same. It compares residency only; even a pass would not qualify
or authorize a receiver harness/production change.

The final bounded code-generation comparison retains those four baseline cells
and adds only optimization-3 cells for both compilers with explicit
`-C force-frame-pointers=yes -C force-unwind-tables=yes`. The eleven Rust models
and all 24/6/96 oracles are unchanged. Each compiler's actual `-C help` output
must list both options; unknown or rejected options fail the cell. Exact
compiler arguments are retained with compiler, runner, sysroot, inputs and ELF
identities. Baseline and explicit-option artifacts have distinct names.

The [rustc code-generation reference](https://doc.rust-lang.org/rustc/codegen-options/index.html)
documents these options as forcing frame pointers and unwind-table generation.
This tests a compiler condition only. A pass does not authorize those flags in
the real receiver or required CI, change panic policy or a pin, attribute the
actual receiver failure, or replace any original failed baseline. This is the
last planned std-only matrix extension; actual failure localization remains
required afterwards.
