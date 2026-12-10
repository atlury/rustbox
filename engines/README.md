# Generator engines

| Consumer | Engine and provenance | Rustbox changes |
| --- | --- | --- |
| Flex | [redfa 0.0.3](https://crates.io/crates/redfa/0.0.3) | Uses `core` and `alloc`. The minimizer tracks visited states with a `BTreeSet`, removing the `bit-set` dependency. |
| Bison | [lilytub-lalr 0.1.17](https://crates.io/crates/lilytub-lalr/0.1.17) | Uses `core` and `alloc` with ordered maps for symbols and state lookup. Accepts numbered productions and computes LALR tables. |

Both are library targets. Their upstream license and attribution files accompany the source. The allocation exception in the [project goal](../GOAL.md#allocation-exception) applies to both. Linux command-line frontends, a global allocator backend, and process startup are separate integration work.
