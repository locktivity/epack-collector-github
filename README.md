# epack-collector-github

An epack collector built with the [Component SDK](https://github.com/locktivity/epack) that gathers GitHub organization security posture metrics.

See [docs/](docs/) for detailed documentation.

## What It Collects

- **Posture Summary**: Branch protection and security features coverage percentages
- **Access Control**: Organization-level 2FA enforcement status
- **Branch Protection Rules**: Per-rule coverage from classic branch protection rules and rulesets (PR requirements, reviews, status checks, signed commits, admin enforcement, force pushes, deletions, linear history)
- **Security Features**: Per-feature coverage (vulnerability alerts, code scanning, secret scanning, push protection, Dependabot)
- **Access**: The two-factor requirement, SAML single sign-on, members, admins and their two-factor authentication, fine-grained tokens, deploy keys, and installed GitHub Apps
- **Vulnerability scanning**: Dependabot, code scanning, and secret scanning coverage, with open alerts by severity and the overdue ones

At `audit` and `internal` levels the collector also gathers per-repo
configuration, member and repository inventories, teams and repository
access, security-finding inventories,
CODEOWNERS, webhooks, deploy keys, Actions runners, deployment environments,
installed GitHub Apps, fine-grained token grants, and a security-relevant
audit-log slice. See [Collection levels](#collection-levels).

## Collection levels

The collector reads the `level` config key (`trust`, `audit`, or `internal`,
default `trust`) and gathers more detail at higher levels. Levels are
cumulative. The level it ran at is stamped on the output as
`collected_at_level`.

- **trust**: organization-level pass/fail and percentage signals only. No repo
  names, member names, configurations, or findings.
- **audit**: adds per-repo configuration and rule details, member and repository
  inventories with each member's 2FA status, open security-finding counts,
  CODEOWNERS presence, deployment-environment protection detail, and a row per
  webhook, deploy key, runner, installed App, and token. Lists each team's
  members and repositories, and the people added to each repository directly.
- **internal**: adds each member's last activity, when each deploy key and
  token was last used, full security-finding inventories, CODEOWNERS content
  hashes, and a seven-day audit-log slice.

The collector never emits repository contents, pull request or issue bodies,
webhook secrets, or token values at any level.

See [docs/levels.md](docs/levels.md) for the full per-surface breakdown.

```yaml
collectors:
  github:
    source: locktivity/epack-collector-github@^0.2
    config:
      organization: myorg
      level: audit
```

> **Upgrading to v0.2.x:** the `audit` and `internal` levels require additional
> GitHub App permissions (see below). Bumping the collector version without
> granting them does not fail the run. Each affected surface is left out, with
> a gap that records the permission to grant. The surfaces that need new
> permissions are simply skipped until the App is re-authorized.

## Output and exit codes

The collector emits these artifacts:

- `artifacts/github.details.json`: the detailed posture, described by
  [docs/schema/v1.0.0.json](docs/schema/v1.0.0.json). It is written from the
  audit level.
- `artifacts/github.vcs-posture.json`: the normalized
  `evidencepack/vcs-posture@v1` view of branch protection and repository
  coverage. At every level, its `repositories_present` field records whether
  any repository was in scope. From the audit level, the artifact also has
  the repository count for each percentage.
- `artifacts/github.access-posture.json`: the normalized
  `evidencepack/access-posture@v1` view of who can get into the
  organization and how they sign in.
- `artifacts/github.vuln-scanning.json`: the normalized
  `evidencepack/vuln-scanning@v1` view of Dependabot, code scanning, and
  secret scanning.
- `artifacts/github.collector-result.json`: what the collector could not read
  and why, the GitHub calls it made, and the identity it signed in as.

See [docs/levels.md](docs/levels.md#normalized-artifacts) for what the
access and vulnerability files hold at each level.

A value the collector could not read is left out, as `null` or an absent
field, and the collector result records a gap for it with a code such as
`permission_denied` or `vendor_error`. The collector never writes 0, `false`,
or an empty list in its place. A percentage over no repositories is `null`.
At every level, `scope.repositories_present` records whether any repository is
in scope. From the audit level, `scope` carries the repository counts the
percentages are taken over, and `protected_repository_count` and the
`repository_counts` objects carry the count each percentage is taken of.

When the collector emits, it checks the detailed artifact against its schema
and the normalized artifact against epack's schema for its type. Anything that
does not hold, such as a percentage over no repositories, is listed in the
collector result under `checks`. A check finding never fails the run.

Once the sign-in works, the run exits 0 even when some values are left out. It
fails only when the configuration is invalid (exit 2) or the sign-in fails: a
rejected token or App key exits 3 with `auth_failed`, a refused organization
read exits 3 with `permission_denied`, an organization GitHub does not find
exits 2 with `config_invalid`, and GitHub failing during the sign-in exits 4.

## Required GitHub App permissions

`trust`-level collection reads members, organization roles, fine-grained
tokens, deploy keys, installed Apps, and open alerts for the access and
vulnerability files. The tokens need the organization Personal access tokens
permission (read). The organization roles, which can make a member an admin,
need the organization Custom organization roles permission (read). Without it,
the access file's admin counts and percentages are left out with a
`permission_denied` gap.
`audit` and `internal` add more surfaces, each gated by its own
read-only permission. A missing permission skips just that surface, so you can
grant incrementally. The collector result records a gap with the permission to
grant.

See [docs/configuration.md](docs/configuration.md#required-github-app-permissions)
for the full reference: the per-surface permission table, which surfaces degrade
to warnings when an org feature is unavailable, and the classic-PAT equivalents.

## Quick Start

### Using GitHub App (Recommended)

GitHub App authentication provides better security: not tied to a user, better audit logging, higher rate limits.

```yaml
stream: myorg/github-posture

collectors:
  github:
    source: locktivity/epack-collector-github@^0.2
    config:
      organization: myorg
      app_id: 123456
      installation_id: 78901234
    secrets:
      - GITHUB_APP_PRIVATE_KEY
```

```bash
export GITHUB_APP_PRIVATE_KEY="$(cat /path/to/private-key.pem)"
epack collect
```

See [docs/configuration.md](docs/configuration.md) for GitHub App setup instructions.

### Using `GITHUB_TOKEN` (Brokered Token or PAT)

```yaml
stream: myorg/github-posture

collectors:
  github:
    source: locktivity/epack-collector-github@^0.2
    config:
      organization: myorg
    secrets:
      - GITHUB_TOKEN
```

```bash
export GITHUB_TOKEN=ghp_xxxx
epack collect
```

`GITHUB_TOKEN` can be either:
- a short-lived GitHub installation token injected by a trusted runtime or broker
- a classic personal access token for manual setups

## Binary Download

Download from [GitHub Releases](https://github.com/locktivity/epack-collector-github/releases).

All binaries include [SLSA Level 3](https://slsa.dev/spec/v1.0/levels#build-l3) provenance. Verify with:

```bash
slsa-verifier verify-artifact epack-collector-github-darwin-arm64 \
  --provenance-path epack-collector-github-darwin-arm64.intoto.jsonl \
  --source-uri github.com/locktivity/epack-collector-github
```

## Development

```bash
# Build
make build

# Run locally (with epack SDK)
epack sdk run ./epack-collector-github

# Watch mode: auto-rebuild on file changes
epack sdk run --watch .

# Run conformance tests
epack sdk test ./epack-collector-github

# Or use make targets
make sdk-test
make sdk-run
```

## Testing

The project has three levels of tests:

### Unit Tests

Unit tests use mock interfaces to test collector logic without network calls.

```bash
go test ./...

# Or with make
make test
```

### HTTP-Level Tests

Tests in `internal/github/client_test.go` use `httptest.Server` to verify actual GraphQL request/response behavior. These run automatically with unit tests and verify:

- GraphQL query structure and field selection
- Response parsing and error handling
- Pagination cursor handling
- Rate limit error responses
- Context cancellation

### End-to-End Tests

E2E tests make real HTTP requests to the GitHub API. They are excluded from normal test runs via a build tag and require environment variables:

```bash
# Set required environment variables
export GITHUB_TOKEN=ghp_xxxx          # GitHub API token (classic PAT or short-lived installation token)
export GITHUB_ORG=your-org-name       # Organization to test against

# Run e2e tests (no build step needed - tests run directly)
go test -v -tags=e2e ./internal/collector/...
```

For GitHub App authentication instead of a PAT:

```bash
export GITHUB_APP_ID=123456
export GITHUB_APP_INSTALLATION_ID=78901234
export GITHUB_APP_PRIVATE_KEY="$(cat /path/to/private-key.pem)"
export GITHUB_ORG=your-org-name

go test -v -tags=e2e ./internal/collector/...
```

### Conformance Tests

The epack SDK includes conformance tests that verify the collector meets the component specification:

```bash
# Build first
make build

# Run conformance tests
epack sdk test ./epack-collector-github

# Or use make
make sdk-test
```

### Linting

```bash
make lint
```

### Build for All Platforms

```bash
make build-all
```

## Release

Tag a version to trigger the release workflow:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The GitHub Action will:
1. Run tests and conformance checks
2. Build multi-platform binaries (linux/darwin, amd64/arm64)
3. Generate SLSA Level 3 provenance attestations
4. Publish to GitHub Releases

## License

Apache License 2.0
