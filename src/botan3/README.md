# Experimental arithmetic backend

The optional backend embeds the pinned Botan arithmetic source subset from
`dependencies.lock.json` and uses QCA's secure memory pool. The legacy
arithmetic remains the default while the new implementation is evaluated.

## Building

```sh
cmake -S . -B build -DQCA_EXPERIMENTAL_BOTAN3=ON
cmake --build build
```

No network access, external Botan, upstream configure.py, Git or Python is
needed to build the embedded arithmetic. QCA source archives include all
required sources and the upstream BSD license. The normal build allows
distribution patches; manifest hashes describe the unmodified import.

## Updating the embedded source (maintainers only)

```sh
git clone --depth 1 --branch 3.14.1 https://github.com/randombit/botan.git botan
python3 src/botan3/vendor.py --source /absolute/path/to/botan
python3 src/botan3/vendor.py --source /absolute/path/to/botan --check
```

The maintainer import verifies the locked Git commit and clean upstream tree.
It runs the same minimized upstream configuration for representative Linux,
Windows, macOS and Android targets; it rejects differences in the source
selection or common headers. Only the generated target_info.h is replaced
with QCA's small compiler-driven configuration; upstream arithmetic files
are otherwise unchanged except for normalized line endings. The single
upstream tree and its manifest are checked in.

The allocator is replaced by QCA's own secure memory adapter. Symbols are
hidden in a renamed namespace, and C++20 remains a private build requirement.
Optional architecture-specific assembly modules are disabled. The public
modular-power API does not guarantee a fixed secret exponent width or
constant-time execution.

CI checks both backends, sanitizers, comparative microbenchmarks, platform
builds and an isolated offline build from an exported source archive.
