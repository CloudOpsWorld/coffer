# Security policy

coffer stores passwords and keys, so we treat every security report as urgent.

## Reporting a vulnerability

Please report privately through GitHub's **Report a vulnerability** button on
this repository's **Security** tab (private vulnerability reporting). Do not
open a public issue, pull request or discussion for a security problem.

Include what you can: the affected version or commit, the platform, steps to
reproduce, and what an attacker gains. We acknowledge reports within 3 working
days and keep you informed until a fix is released. We credit reporters in the
release notes unless you ask us not to.

## Supported versions

Only the latest release receives security fixes.

## Verifying a release

Every release lists a `SHA256SUMS` file. Check your download against it
(`sha256sum -c SHA256SUMS`, or `Get-FileHash` on Windows) before installing.

Every archive also carries a signed build-provenance attestation, which proves
it was built by this repository's release workflow from the tagged commit:

    gh attestation verify coffer_<version>_<os>_<arch>.tar.gz --repo CloudOpsWorld/coffer

Releases are immutable: once published, their tag and files cannot change.
