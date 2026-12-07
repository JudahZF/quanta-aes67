# quanta-aes67 project context

quanta-aes67 is the shared sans-IO AES67 core of Quanta. The Lambda PC engine (`../lambda`, by git) and the Qubit IO role (`../qubit/roles/io`, by path) use it.

- A change to the public API changes both users in the same piece of work: `qubit/roles/io/crates/qubit-io` and Lambda. Lambda's git pin hides a break until its revision moves.
- Cite the RFC section for protocol behaviour (RFC 3550, 3551, 3190, 4566, 2974, 7273).
- Run Cargo through `nix develop -c ...`. The host has no C compiler on its PATH. `git add` new files before `nix develop`.
