# Security Policy

## Supported versions

| Version | Security fixes |
|---|---|
| `0.1.x` | Yes |
| Builds from a branch | No, for testing only |

When a new minor version ships, the one before it gets security fixes for 90 days.

## Reporting a vulnerability

Please do not open a public issue. Report it privately through
[GitHub Security Advisories](https://github.com/BulletproofSoftwareAI/bulletproof-core/security/advisories/new)
("Report a vulnerability" on the repository's Security tab). Say which policy or adapter it is, which
version or commit, what an attacker gains, and how to reproduce it with the smallest example you have.
Do not include real credentials.

| Stage | Target |
|---|---|
| We confirm that we have it | 3 business days |
| First assessment | 7 business days |
| Fix or documented mitigation, high or critical | 30 days |

Please wait 90 days, or until a fix ships, before you publish.

A command that a policy should refuse and does not is worth a report. So is a way for an agent to
approve its own action, or to change an audit chain without `verify` noticing.

## What the policies are, and are not

- They run on your machine with your rights, and decide about calls an agent framework shows them.
  They are not a sandbox. A call the framework does not show is not seen. `docs/matrix.md` and
  `manifests/` say what each framework covers.
- They read commands and text by rules. A command can be written in a way the rules do not know.
- The Claude Code and Codex hooks let the call go on when the hook itself fails, except for a policy
  that declares `fail_closed`.
- An agent that can write your hook settings or this package can turn a policy off. Protect those
  files as you protect your shell profile.
- The optional parts have their own trust sections: `docs/daemon.md`, `docs/team.md`,
  `docs/project-file.md` and `docs/mcp-proxy.md`.

## Checking a download

With the release files in one directory:

```sh
shasum -a 256 -c SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity https://github.com/BulletproofSoftwareAI/bulletproof-core/.github/workflows/release.yml@refs/tags/v0.1.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```
