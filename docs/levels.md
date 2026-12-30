# Collection Levels

The GitHub collector has three collection levels. Each one includes everything
in the level before it.

| Level | Question it answers | What it includes |
|---|---|---|
| `trust` (default) | Are controls operating effectively? | Percentages and yes-or-no settings for branch protection, security features, two-factor authentication, members, credentials, and scanner coverage. Does not include repository names, member names, or individual alerts. |
| `audit` | Can a reviewer independently verify the controls? | Adds your repositories, members, teams, and who has access to each repository. Also adds branch protection rules, two-factor status, open alert counts, webhooks, deploy keys, self-hosted runners, installed Apps, fine-grained tokens, environments, the names of Actions secrets, which repositories have a CODEOWNERS file, audit log event counts, and the counts behind each percentage. |
| `internal` | Can someone investigate and remediate issues? | Adds individual security alerts, seven days of audit log events, each member's last activity, when each deploy key and fine-grained token was last used, and a hash of each CODEOWNERS file. |

## Configuration

Set the level in your epack.yaml under the collector's `config` block:

```yaml
collectors:
  github:
    source: locktivity/epack-collector-github@^0.4
    config:
      organization: myorg
      level: audit
```

The default is `trust`. The output records the level in `collected_at_level`.

`audit` and `internal` require additional GitHub App permissions beyond `trust`.
See [Required GitHub App permissions](configuration.md#required-github-app-permissions).
If a permission is missing, or your GitHub plan doesn't include a feature, the
run still succeeds and that data is left out. The collector result,
`artifacts/github.collector-result.json`, records a gap for each missing value
with the reason and what to do about it. The code is `permission_denied` for a
missing permission and `not_licensed` for a feature your plan doesn't include.

Other conditions, such as alerts turned off on some repositories, are warnings
in the collector result and need no action. The warning text is included from
the audit level.

## Normalized artifacts

The collector writes three normalized files at every level. Below the audit
level, they include percentages and yes-or-no values, and leave out the counts.

- **`artifacts/github.vcs-posture.json`**: branch protection coverage and
  the share of repositories the scan covered. From the audit level it adds
  the repository counts.
- **`artifacts/github.access-posture.json`**: the two-factor requirement,
  SAML single sign-on, and percentages and yes-or-no values for members,
  admins, credentials, and installed Apps. From the audit level it adds the
  counts behind them. Its members are the organization's members and
  outside collaborators. Its admins are the owners and the members with an
  organization role based on admin, such as All-repository admin, or every
  member when the members' base permission is admin. Its
  credentials are the fine-grained personal access tokens approved for the
  organization and the deploy keys of the in-scope repositories, less the
  tokens that expired and the deploy keys GitHub disabled.
- **`artifacts/github.vuln-scanning.json`**: one entry each for Dependabot,
  code scanning, and secret scanning. Each has the scanner's coverage of the
  in-scope repositories. The Dependabot and code scanning entries also say
  whether any open alert is rated critical or high, and whether any is
  overdue. From the audit level they add the counts by severity.

A finding is overdue when it is rated critical and was created more than 30
days ago, or rated high and created more than 90 days ago. A Dependabot
alert takes the severity of its vulnerability. A code scanning alert takes
the security severity of its rule, and an alert from a rule that is not a
security query is not counted. Secret scanning alerts have no severity.

Two-factor status comes from GitHub's list of members without two-factor
authentication and its list of outside collaborators without it. Whether
the organization requires SAML single sign-on is not available from
GitHub's organization API. So every member and outside collaborator counts
as able to sign in without SSO, including the members linked to SAML.

No fine-grained token or deploy key counts as unrestricted. A token has only
the permissions and repositories it was given, and a deploy key works on
one repository. The rotation values count the deploy keys created more than
90 days ago. GitHub's list of token grants has no creation date, so the
rotation values are left out with an `unsupported` gap when the
organization has approved any fine-grained token.

A GitHub organization has no built-in root account. So
`root.root_accounts_present` and `root.root_access_keys_present` are false
and `root.root_mfa_coverage_pct` is null. From the audit level the root
counts are 0.

Some values have no data in GitHub, so they are always left out with an
`unsupported` gap:

- when each member last signed in
- the severity of secret scanning alerts

GitHub reports whether an organization requires SAML single sign-on only to
enterprise owners, so `sign_in.sso_required` is left out with a `not_read`
gap.

To read these files at trust, the collector lists the members, owners,
outside collaborators, the members and outside collaborators without
two-factor authentication, the organization roles and the members with
each one based on admin, deploy keys, installed Apps, fine-grained token
grants, SAML identities, and the open code scanning and Dependabot alerts.
Leaving a kind out of the `collect` config key skips the lists that feed
only its file.

## What each level adds

### Posture (`posture`, `scope`)

- **trust**: branch-protection coverage % (classic branch protection rules and
  active rulesets), security-features coverage %, repositories-coverage %
  against the include / exclude patterns, and whether any repository is in
  scope (`scope.repositories_present`).
- **audit**: the repository counts behind the percentages, in
  `scope.repository_count`, `scope.included_repository_count`,
  `posture.protected_repository_count`, and the `repository_counts` objects in
  `branch_protection_rules` and `security_features`.

### Access control (`access_control`)

- **trust**: organization-wide two-factor-required flag.
- **audit**: default repository permission, members-can-create-repositories flag
  (from `GET /orgs/{org}`).

### Branch protection rules (`branch_protection_rules`)

- **trust**: per-rule coverage % across in-scope repos (PR required, approving
  reviews, dismiss-stale-reviews, code-owner reviews, status checks, signed
  commits, admin enforcement, force pushes blocked, deletions blocked, linear
  history).

A rule counts as in place on a repository when the default branch's classic
branch protection rule or an active repository, organization, or enterprise
ruleset supplies it. Rulesets in evaluate mode do not count, because they only
report what they would have blocked. Approving reviews count when at least one
approval is required. A ruleset's status checks rule counts when it names at
least one check, since GitHub's rule has no effect until it does.

GitHub returns a repository's classic branch protection rule only to a caller
with admin rights on the repository, Administration read for a GitHub App, and
returns none, with no error, to others. It hides the repository's
`security_and_analysis` block from the same callers. When that block is hidden
and no classic rule came back, a rule no active ruleset supplies is left out
with a `permission_denied` gap, rather than counted as not in place.

A percentage is `null` when the rule could not be determined for at least one
repository, for example when GitHub refused the request for a repository's
ruleset rules, and the gap in the collector result records the cause. Admin enforcement is also
`null` when it depends on a ruleset whose bypass list the token cannot see.

### Security features (`security_features`)

- **trust**: per-feature coverage % (vulnerability alerts, code scanning, secret
  scanning, push protection, Dependabot security updates).
- **audit**: `per_repo[]` rows with the booleans behind the percentages plus
  open-alert counts by type (secret-scanning, code-scanning, Dependabot).
- **internal**: `findings[]` inventories per type (identifiers, severities,
  locations, states; never the secret values themselves).

The open-alert counts (audit) and findings inventories (internal) come from
one listing of each repository's open alerts of each type, so a repository's
count matches the rows the inventory holds for it. Both require the matching
alert-read permissions and the feature enabled on the repository. Where code
scanning, secret scanning, or Dependabot alerts are not enabled, the count is
0, the inventory has no alerts for the repository, and a `warning` is
recorded. Where the permission is missing, the count is `null` and an
inventory missing any repository is left out, each with a gap, and a
`permission_error` is recorded. The collector lists at most 5,001 alerts per
repository and type. A repository that reaches that many gets a `null` count,
since it may have more.

The sections below start at `audit`. A trust run reads some of the same lists
for the access and vulnerability files. See
[Normalized artifacts](#normalized-artifacts).

### Members (`members`)

- **trust**: not included.
- **audit**: member / admin / outside-collaborator counts, pending-invitations
  flag, and `per_member[]` rows (login, name, role, SAML NameID, two-factor
  status). `name` is
  the public GitHub profile display name: user-set, so it is empty for anyone
  who has not set one. Member names arrive in one bulk query;
  outside-collaborator names are looked up per login, capped at 200 lookups
  per run. When name coverage is partial for any reason other than an unset
  profile, the collector result includes a run warning. `saml_name_id` is the
  NameID of a member's linked SAML identity. The identity provider sets it,
  and an access review can match each member to their identity provider
  account by it. An outside collaborator's two-factor status comes from
  GitHub's list of outside collaborators without it.
- **internal**: adds each member's last activity.

### Repository access (`repository_access`)

- **trust**: not included.
- **audit**: who has access to each in-scope repository.
  - `per_team[]`: each team's slug, name, and parent team, its members and their
    team roles, and the repositories it can access with its role on each.
    Members of child teams are listed too.
  - `direct_collaborators[]`: people given direct access to a repository, with
    the repository and their role. GitHub gives their highest role from any
    source, so an owner with direct access is listed as `admin`.
  - `organization_roles[]`: organization roles that give access to every
    repository, such as All-repository read, and the members who have them.
  - `team_count` and `direct_collaborator_count`.
- **internal**: nothing more.

Every member also has the organization's base permission on every repository,
in `access_control.default_repository_permission`. Owners have admin access to
every repository. To see everything one person can access, check these as well
as the rows above.

If a team's members or repositories can't be read, that list is `null` with a
gap. If direct collaborators can't be read for any in-scope repository, the
whole list and its count are left out, with a gap that says how many
repositories could not be read.

### Repositories (`repositories`)

- **trust**: not included.
- **audit**: counts by visibility and default-branch protection, the
  organization's count of archived repositories (which are never in scope), and
  `per_repo[]` rows (name, visibility, archived, default branch, timestamps,
  primary language, size) with per-repo branch-protection detail: the classic
  branch protection rule, the effective protection (each rule as true, false,
  or null, with the mechanisms that supply it), and the rulesets on the default
  branch (name, source, enforcement, rule types, and the bypass list when the
  token can see it).
- **internal**: adds each repository's description, topics, license, and star
  count.

### CODEOWNERS (`codeowners`)

- **trust**: not included.
- **audit**: `per_repo[]` presence rows (repository, present, path). The path
  is the file GitHub uses, which is the first CODEOWNERS it finds in
  `.github/`, the root, or `docs/`, in that order.
- **internal**: adds a SHA-256 hash of each file. File contents are never
  included.

### Webhooks (`webhooks`)

- **trust**: not included.
- **audit**: org / repo webhook counts, count-by-event, and per-webhook rows
  (id, active, content type, events, URL host only, last response code /
  status).
- **internal**: nothing more.

### Deploy keys (`deploy_keys`)

- **trust**: not included.
- **audit**: total and read-write counts, and per-key rows (repository, id,
  title, read-only, created-at, fingerprint; the public key is fingerprinted,
  never emitted).
- **internal**: adds when each key was last used.

### Actions (`actions`)

- **trust**: not included.
- **audit**: org / repo self-hosted runner counts and org Actions secret
  count, per-runner rows (id, name, OS, status, busy, labels), and org Actions
  secret names (names only, never values).
- **internal**: nothing more.

### Environments (`environments`)

- **trust**: not included.
- **audit**: environment count, count of environments with required
  reviewers, and `per_environment[]` rows: repository, name, required
  reviewers (team slugs and user logins), self-review prevention, wait timer,
  deployment branch policy (any / protected branches / custom, with the custom
  branch and tag patterns), administrator bypass, GitHub Apps enforcing custom
  deployment protection rules, and timestamps.
- **internal**: nothing more.

### Apps (`apps`)

- **trust**: not included.
- **audit**: installed-App count and per-installation rows (app slug / id,
  suspended, permissions, timestamps, repository selection, subscribed
  events).
- **internal**: nothing more.

### Fine-grained tokens (`tokens`)

- **trust**: not included.
- **audit**: grant count and per-token rows (id, owner, token name,
  permissions with their access levels, expires-at; token values are never
  emitted).
- **internal**: adds when each token was last used.

Requires a fine-grained personal access token policy on the organization.
Without one, tokens are left out with a gap.

### Audit log (`audit_log`)

- **trust**: not included.
- **audit**: `count_by_category` of security-relevant events over the last 7 days.
- **internal**: adds the events themselves in `events[]` (action, actor, repo,
  timestamp), up to the limit in [Truncation](#truncation).

Requires GitHub Enterprise Cloud. Without it, the audit log is left out with a
gap.

## Truncation

Long lists are cut off to keep the files within the collector's size limit:

| List | Limit | Kept first |
|---|---|---|
| Repositories | 5,000 | private first, then most-recently-pushed |
| Members | 10,000 | role rank (owner first), then login ascending |
| Teams | 5,000 | slug ascending |
| Direct collaborators | 10,000 | admins first, then repository, then login |
| Environments | 5,000 | those with required reviewers, then repository, then name |
| Security findings | 5,000 per type, per repo | severity descending, then created-at |
| Audit log | 5,000 events | API order, most recent first |
| Actions runners and secret names | 10,000 per list | API order |
| Installed Apps | 10,000 | API order |

A list that is cut off sets `truncated` and counts the rows left out. The
Actions and Apps lists set only `truncated`, because their counts come from
GitHub and are still complete.

Some lists are also read only up to a cap. A list that reaches its cap may
hold more than was read, so the counts taken from it are null, with the
schema's `x-epack-null` saying why, and the rows read are flagged `truncated`:

| List | Read cap |
|---|---|
| Members, owners, outside collaborators, the members and outside collaborators without two-factor authentication, and the members with each organization role that gives access to every repository | 50,000 logins per list |
| SAML identities | 50,000 |
| Webhooks | 200 per list: the organization's, and each repository's |
| Teams | 10,000 |
| A team's members, and a team's repositories | 5,000 per team |
| Direct collaborators | 5,000 per repository |
| Deploy keys | 1,000 per repository |
| Fine-grained token grants | 5,000 |
| Security alerts | 5,001 per type, per repo |

Webhooks also leave `count_by_event` out when a list reaches its cap. When the
list of members without two-factor authentication reaches its cap, two-factor
status is left out for every member, since members past the cap would read as
having it on. The same holds for outside collaborators when their list
reaches its cap.

## Never emitted, at any level

Repository contents, pull request and issue bodies, full webhook URLs and
webhook secrets, deploy-key and SSH public-key material (fingerprinted only),
Actions secret values, the secrets secret scanning found, CODEOWNERS file
contents (hashed only), and token values are never collected.
