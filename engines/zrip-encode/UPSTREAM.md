zrip-encode-0.10.11 from crates.io, SHA-256 `9da2c55532dbf13078afbebe13275deedfca52a509ae6009d53eff22d129e9eb`. Only the source modules in the alloc-only build, readme and MIT license are included. The local manifest uses the offline path graph.
PushEncoder::with_checksum exposes the existing frame checksum setting for dictionary streams.

The local crate always uses no_std. The checkout drops code gated on
std, nightly and long-distance matching (ldm), which the manifest does
not expose. The private Options flag was unused. Removing it changes the
derived Debug representation. The public LdmParams type remains available.
Cargo rejects unknown configuration names in this crate.
