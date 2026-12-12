# Distribution packaging

The Ubuntu PPA remains the published distribution channel. The RPM spec and
distribution CI are preparation for independent Debian and Fedora packages,
not a claim that either archive has accepted QCA3.

- Build against the distribution Qt 6, OpenSSL and Cyrus SASL.
- Keep QCA2 and QCA3 co-installable; do not replace or obsolete QCA2.
- Fedora: use the release-tag archive as Source0; validate the SRPM with mock,
  check rpmlint and test co-installation with Fedora's QCA2.
- Debian: validate a quilt source package with sbuild, lintian and autopkgtest.
  The initial container job is a binary packaging check, not an sbuild result.
- Review the complete source licensing and copyright inventory before
  submitting. The initial RPM license expression is provisional.
- The private Botan arithmetic snapshot uses internal interfaces not exposed
  by the public Botan library and has an isolated namespace. Review its
  provenance and bundling with the distribution maintainers. The portable
  Argon2 reference code is another vendored component; the OpenSSL provider
  uses native Argon2 on OpenSSL versions with the required API. Verify the
  actual linked sources and declare any applicable bundled components.
- Review Debian multiarch paths, shlibs/symbol version floors, the DEP-5
  copyright file and the watch file before uploading. Existing SDK/PPA paths
  must not be changed without testing downstream consumers.

For a release source package, use the existing `debian/prepare-source`
script with an immutable release tag, distribution and Debian revision.
For an installed-package check, run `sh debian/tests/installed-consumer`.
