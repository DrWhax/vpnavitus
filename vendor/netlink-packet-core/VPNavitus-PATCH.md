# vpnavitus patch for netlink-packet-core 0.8.2

This directory contains the crates.io `netlink-packet-core` 0.8.2 release
(original crate checksum
`b897d7bd4f0af82e68d40d0344cf37e97f9c97ddf74a098de3e4da05e96ca395`).

The Rust sources are unchanged. The only functional manifest change aliases the
maintained, API-compatible `pastey` 0.2.3 crate as `paste`, replacing archived
`paste` 1.0.15 and resolving RUSTSEC-2024-0436. The root `Cargo.toml` selects
this copy through `[patch.crates-io]`.

When upstream publishes a release without `paste`, remove this directory and
the root patch after updating the netlink dependencies and rerunning the full
Rust 1.80 and Linux integration suites.
