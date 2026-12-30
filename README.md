# epack-collector-github

An [epack](https://github.com/locktivity/epack) collector for GitHub organizations. It collects branch protection, security features, access, and open security alerts.

See [docs/](docs/) for the full documentation.

## What It Collects

- **Branch protection**: the percentage of repositories with each rule in place, from classic branch protection rules and rulesets
- **Security features**: the percentage of repositories with Dependabot alerts, Dependabot security updates, code scanning, secret scanning, and push protection turned on
- **Access**: the two-factor requirement, SAML single sign-on, members, admins, fine-grained tokens, deploy keys, and installed GitHub Apps
- **Vulnerability scanning**: Dependabot, code scanning, and secret scanning coverage, and whether any Dependabot or code scanning alerts are critical, high, or overdue

The `audit` and `internal` levels add more detail.

## Collection levels

Set `level` in the config to `trust`, `audit`, or `internal`. The default is
`trust`. Each level includes everything in the one before it.

- **trust**: percentages and yes-or-no settings for the whole organization. It
  does not include repository names, member names, or individual alerts.
- **audit**: adds your repositories, members, teams, and who has access to each
  repository. Also adds branch protection rules, two-factor status, open alert
  counts, webhooks, deploy keys, runners, installed Apps, fine-grained tokens,
  environments, and which repositories have a CODEOWNERS file.
- **internal**: adds individual security alerts, seven days of audit log events,
  each member's last activity, when each deploy key and token was last used,
  and a hash of each CODEOWNERS file.

The collector never includes repository contents, pull request or issue text,
webhook secrets, or token values.

See [docs/levels.md](docs/levels.md) for the full list.

```yaml
collectors:
  github:
    source: locktivity/epack-collector-github@^0.4
    config:
      organization: myorg
      level: audit
```

The `audit` and `internal` levels need more GitHub App permissions than
`trust`. If one is missing, the run still succeeds. The collector result lists
what was left out and the permission to grant.

## Output and exit codes

The collector emits these artifacts:

- `artifacts/github.details.json`: the detailed posture, described by
  [docs/schema/v1.0.0.json](docs/schema/v1.0.0.json). It is written from the
  audit level.
- `artifacts/github.vcs-posture.json`: branch protection and repository
  coverage in epack's `evidencepack/vcs-posture@v1` format. The repository
  counts behind the percentages are added at the audit level.
- `artifacts/github.access-posture.json`: members, admins, sign-in settings,
  tokens, deploy keys, and installed Apps in epack's
  `evidencepack/access-posture@v1` format.
- `artifacts/github.vuln-scanning.json`: Dependabot, code scanning, and secret
  scanning in epack's `evidencepack/vuln-scanning@v1` format.
- `artifacts/github.collector-result.json`: what the collector could not read
  and why, the GitHub calls it made, and the identity it signed in as.

See [docs/levels.md](docs/levels.md#normalized-artifacts) for what each
posture file includes at each level.

A value the collector could not read is left out, as `null` or an absent
field, and the collector result records a gap for it with a code such as
`permission_denied` or `vendor_error`. The collector never writes 0, `false`,
or an empty list in its place. Percentages are `null` when no repositories are
in scope.

The collector checks each file against its schema and lists any problem in the
collector result under `checks`. These problems do not fail the run.

Once the sign-in works, the run exits 0 even when some values are left out. It
fails only in these cases:

| Exit code | Code | Cause |
|---|---|---|
| 2 | `config_invalid` | The configuration is invalid, or GitHub has no organization by that name |
| 3 | `auth_failed` | GitHub rejected the token or App key |
| 3 | `permission_denied` | The credential is not allowed to read the organization |
| 4 | | GitHub returned an error during sign-in |

## Required GitHub App permissions

`trust`-level collection reads members, organization roles, fine-grained
tokens, deploy keys, installed Apps, and open alerts for the access and
vulnerability files. The tokens need the organization Personal access tokens
permission (read). The organization roles, which can make a member an admin,
need the organization Custom organization roles permission (read). Without it,
the access file's admin counts and percentages are left out with a
`permission_denied` gap.

`audit` and `internal` need more read-only permissions. You can grant them one
at a time. The collector leaves out the data for any that are missing and lists
the permission to grant in the collector result.

See [docs/configuration.md](docs/configuration.md#required-github-app-permissions)
for the full list of permissions and the equivalent scopes for a classic token.

## Quick Start

### Using GitHub App (Recommended)

A GitHub App is not tied to one person's account and has higher rate limits.

```yaml
stream: myorg/github-posture

collectors:
  github:
    source: locktivity/epack-collector-github@^0.4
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

### Using `GITHUB_TOKEN`

```yaml
stream: myorg/github-posture

collectors:
  github:
    source: locktivity/epack-collector-github@^0.4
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
- a short-lived GitHub App installation token
- a classic personal access token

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
