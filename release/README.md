# Release channels

| Tag | Image | Moved by |
|---|---|---|
| `:latest`, `:2`, `:2.x`, `:2.x.y` | newest release of the Agent (`Dockerfile.agent`) | a `v2.X.Y` tag on `main` |
| `:2.x.y-<pre>` | Agent pre-release, e.g. `:2.1.0-beta.1` | a `v2.X.Y-pre` tag on `main` |
| `:beta` | newest Agent release or pre-release | a `v2.*` tag on `main` |
| `:1`, `:1.x`, `:1.x.y` | 1.x client (`Dockerfile`) | a `v1.X.Y` tag on `main` |
| `:1.x.y-<pre>` | 1.x pre-release | a `v1.X.Y-pre` tag on `main` |

Tags must be strict semver (`v1.X.Y[-pre]`, `v2.X.Y[-pre]`); others fail.
Pre-releases never move `:latest`, `:1`, `:1.X`, `:2` or `:2.X`. A `v2.*`
tag never moves any `:1` tag, a `v1.*` tag never moves `:latest`, and no
channel tag moves to a lower version than the image it points at. A final
2.x release is marked as the latest GitHub release; pre-releases and 1.x
releases never are.

Every image is signed with cosign (keyless, GitHub OIDC) and carries an
SPDX SBOM attestation. Agent images also carry signed SLSA provenance for
each platform:

```
cosign verify ghcr.io/seawise-io/seawise-client:latest \
  --certificate-identity-regexp '^https://github.com/seawise-io/seawise-client/.github/workflows/release.yml@refs/tags/v2\.' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Signed update metadata (TUF)

Update notices and the signing key set are published as a TUF repository
(`tools/tuf/README.md`). Root and targets keys stay offline. The snapshot
and timestamp keys are held only by the Seawise.io publishing job, the
single online signer; no workflow in this repository holds a TUF key.
