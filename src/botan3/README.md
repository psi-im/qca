# Experimental arithmetic backend

The optional backend uses Botan arithmetic from the version and commit in
`dependencies.lock.json`. QCA's own secure memory pool handles allocations.
The old arithmetic remains the default until the modern backend is validated.

## Source import

```sh
git clone --depth 1 --branch 3.14.1 https://github.com/randombit/botan.git botan
cmake -S . -B build -DQCA_EXPERIMENTAL_BOTAN3=ON -DQCA_BOTAN3_SOURCE_DIR=/absolute/path/to/botan
```

CMake calls `import.py`, which verifies the clean checkout against the lock,
runs the upstream minimal configure for bigint and numbertheory, omits
unrelated translation units and copies upstream sources, headers and license
to `build/src/botan3-import`. The generated manifest contains file hashes,
compiler/OS/architecture information and the upstream commit.
The snapshot can be copied to another compatible build environment; pass
`-DQCA_BOTAN3_IMPORT_DIR=/path/to/snapshot` instead of the source checkout.
This mode does not require Git, Python or network access during QCA configure.
The manifest detects accidental modification; it is not a signature.

No upstream arithmetic source is modified. QCA substitutes the allocator,
renames the namespace, hides symbols and discards unused functions at link.
C++20 is private to QCA. The public modular-power API does not guarantee
a fixed secret exponent width or constant-time execution.

The CI experiment checks Linux, Windows/MSVC, macOS and Android;
a single target architecture is required per build (no universal macOS
binary in one configure). The snapshots are generated per target, not
yet checked into the repository or distributed as release sources.
