# Minimal unwind comparison

These five tests reduce the earlier 24-cut schedules to one caught u8 panic or
four scalar catches with one deliberate panic. The resource cases retain one
ordinary socket owner outside catch and require two WouldBlock observations
before its drop, then peer EOF. There is no control buffer, packet reception,
PIDFD, genuine owner, unsafe code or new public API.

The same source compiles in three variants: std only, ordinary socketpair from
unmodified upstream a1c13cc103454c4cc14c86e771794d85a05daf29 (the parent before
the first fork patch), and the same API from current diagnostic receiver
8d2b34af3184aa8fe15590f28f6d49b2fef5369a. Only the socket factory changes. The
actual retained receiver API does not exist upstream; this comparison cannot
be described as an identical old/new receiver test or parser-cause proof.

The dedicated workflow uses the patched QEMU 9.2.0 family from the original
failing cell, records its exact executable hash, and builds the same fixed
version/patches/configuration if the cache is unavailable; it never substitutes
the distro runner. Rust 1.65 optimization 0 and 3 plus Rust 1.100 optimization 3 remain
separate cells. Every variant must list exactly all five tests, run each once,
and produce the exact singleton pass. A failed test, bounded output failure,
timeout, unresolved child or missing evidence is never counted as passing.
The direct and Cargo probes explicitly agree on optimization, debug assertions,
overflow checks, codegen units, panic unwinding, debug info, LTO and incremental
settings. Cargo's actual emitted test profile is checked; manifests, dependency
locks, compiler arguments and selected ELF hashes are retained. Dependencies
and factory implementation are intentional variant differences. Any unresolved
test child stops every later test or compiler launch before final cleanup.
Sixteen codegen units retain the original non-incremental release default;
this diagnostic does not introduce a single-codegen-unit workaround. A matched
version/build recipe does not prove the historical QEMU executable identity,
whose hash was not retained; each new cell binds its own actual selected runner.

The original receiver, retained default/hook fixtures, main CI matrix, platform
pin and all qualification requirements are unchanged. This is diagnosis only;
no compiler flag, cell exclusion or accepting supplier follows from a pass.
