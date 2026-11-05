# quanta-aes67 project context

quanta-aes67 is the shared sans-IO AES67 core of Quanta. The Lambda PC engine (`../lambda`, by git) and the Qubit IO role (`../qubit/roles/io`, by path) use it. Read `README.md` and the Lambda AES67 plan (`../lambda/plans/2026-11-05-lambda-aes67-plan.html`) before you change behaviour.

- Keep it sans-IO: no sockets, threads, files or clocks. No PTP here; Tunnel (`../tunnel`) owns PTP.
- Do not depend on Tunnel or any other Quanta repo. Lambda pulls this crate by git, so a path dependency does not resolve. Callers convert their own time and rate types.
- `Receiver` and `Packetiser` allocate only in `new`. Their other methods must not allocate, lock or do I/O. `tests/no_alloc.rs` checks this; keep it true.
- A change to the public API changes both users in the same piece of work: `qubit/roles/io/crates/qubit-io` and Lambda.
- Cite the RFC section for protocol behaviour (RFC 3550, 3551, 3190, 4566, 2974, 7273).
- Run Cargo through `nix develop -c ...`. The host has no C compiler on its PATH. `git add` new files before `nix develop`.
- Write docs in Simplified Technical English: short, clear sentences and consistent terms.
- Every test must have a clear, long-term purpose. No filler tests.
