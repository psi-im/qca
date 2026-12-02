# Experimental arithmetic backend

This opt-in experiment compares the existing Botan 1.6.2 arithmetic
with Botan 3.14.1 (commit `01af88c039fcfaedc418b1af4d6d3a139674e591`).
It does not change the default backend or supported compiler matrix.

Supply an unmodified checkout via `QCA_BOTAN3_SOURCE_DIR` and set
`QCA_EXPERIMENTAL_BOTAN3=ON`. The initial experiment supports native
Linux x86_64 only. CMake invokes the upstream minimal configuration for
`bigint,numbertheory` and consumes its exact source manifest. No source
is downloaded by CMake. Only the allocator translation unit is replaced.
The remaining source is compiled into QCA with a renamed namespace,
hidden visibility and a private C++20 requirement.

The upstream Botan source is BSD-2-Clause licensed; see its LICENSE
file. The upstream source checkout is intentionally not vendored in this
experimental branch. Before release, arrange reproducible source
distribution and retain upstream license notices.

The QCA wrapper preserves signed network byte serialization and public
BigInteger layout. The modern backend uses upstream modular arithmetic.
Neither backend's public modular-power interface guarantees a fixed
secret exponent width or constant-time execution.

The dedicated CI job compares focused tests, shared library size,
dynamic dependencies, exported symbols and modular arithmetic benchmarks
on a single runner. Results are not assumed until CI completes.
