# GNU binutils qualification

Run on each native Linux architecture. Use a staged Rustbox installation, a clean GNU binutils 2.42 source tree and a new output directory. The first command also runs against the compact install. It needs Python 3 with assertions enabled, a C compiler and independent GNU sed and ar in the system path.

```sh
python3 tests/toolchain/installed.py "$stage/usr/bin"
bash tests/toolchain/binutils.sh "$stage/usr/bin" "$source/binutils-2.42" "$work/binutils-build"
```

The installed tests run 70 commands per profile. They compare deterministic `ar cru` output, reject incompatible modifiers without changing the archive, and check deferred `sed -e` reads against GNU sed. Cases include binary data, missing files, repeated reads and early termination. Separate checks cover unsupported scripts and output aliasing.

The build puts the full install first in PATH. A second directory provides only Bash (also as sh), Make, gcc, cc, g++, as and ld. Native compilers can use their own internal tools and absolute paths remain available. This exercises restricted command lookup on a host with development headers and libraries. Full rootfs isolation remains open.

The default run omits manuals and Info pages. Configure probes for makeinfo and ar plugin support may fail. The build uses ordinary objects without LTO. Set `WITH_INFO=1` to supply host makeinfo for a separate run. See [binutils.sh](binutils.sh) for optional components disabled in this profile.

Inspect `configure.log` and `build.log` in the output directory. The driver checks five generated translation Makefiles and the versions of eight tools. It assembles a native object, archives it, links the archive, inspects the ELF header and symbol, and verifies that the linker evaluates `--defsym test=start+16`. The linker build also exercises Flex custom input and buffer switching, and Bison yacc output and lookahead handling. These checks do not cover the full upstream testsuite.
