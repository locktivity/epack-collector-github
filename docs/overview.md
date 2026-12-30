# GitHub Posture Collector

This collector shows how your GitHub organization protects its code and who has access to it.

## What It Collects

- **Branch protection**: the percentage of repositories whose default branch requires pull requests, reviews, status checks, signed commits, and other rules, from classic branch protection rules and rulesets
- **Security features**: the percentage of repositories with Dependabot alerts, Dependabot security updates, code scanning, secret scanning, and push protection turned on
- **Access**: the two-factor requirement, SAML single sign-on, members, admins, outside collaborators, fine-grained tokens, deploy keys, and installed GitHub Apps
- **Vulnerability scanning**: Dependabot, code scanning, and secret scanning coverage, and whether any Dependabot or code scanning alerts are critical, high, or overdue
- **Scope**: which repositories were included and the percentage of the organization they cover

At the `audit` level, the collector also lists your repositories, members, teams, and who has access to each repository. See [Collection levels](levels.md) for what each level adds.

The collector writes up to three files in epack's normalized formats:

- `artifacts/github.vcs-posture.json` (`evidencepack/vcs-posture@v1`): branch protection and repository coverage
- `artifacts/github.access-posture.json` (`evidencepack/access-posture@v1`): members, admins, sign-in settings, tokens, deploy keys, and installed Apps
- `artifacts/github.vuln-scanning.json` (`evidencepack/vuln-scanning@v1`): scanner coverage and open alerts

Some fields in these formats can't be filled from GitHub, such as when a member last signed in. The collector leaves them out and records a gap with the reason. To skip a file, leave it out of the `collect` config key.

## Not Collected

GitHub offers the following through its API, and the collector does not read them.

- **Custom role definitions and pending access.** The permissions in custom repository roles, pending invitations to teams and repositories, and the identity provider groups connected to teams. Teams, direct collaborators, and organization roles that give access to every repository are collected.
- **Actions configuration and other secrets.** Which actions the organization allows, the default permissions of the GITHUB_TOKEN, runner groups, and secrets and variables other than the organization's Actions secrets, which the collector lists by name.
- **Security settings beyond the alerts.** Code security configurations, requests to dismiss alerts or bypass push protection, custom secret scanning patterns, and protection of branches other than the default branch. Open alerts and the default branch's rules are collected.
- **Single sign-on and the enterprise.** Identities provisioned through SCIM, credentials members have authorized for SAML single sign-on, and settings of the enterprise that owns the organization.
- **IP allow list.** Whether the organization has an IP allow list enabled, and the allowed addresses. GitHub exposes these through its GraphQL API.

The coverage reference lists what the collector reads of the GitHub API, and everything else the API offers with why it is left out, checked against GitHub's published API description: https://github.com/locktivity/epack-collector-github/blob/main/docs/coverage.md

## How It Works

1. The collector signs in with a GitHub App or a `GITHUB_TOKEN`.
2. It reads your repositories, their branch protection rules and rulesets, and their security settings.
3. It reads your members, owners, outside collaborators, organization roles, tokens, deploy keys, and installed Apps for the access file.
4. It reads each repository's open code scanning and Dependabot alerts for the vulnerability file.
5. At the `audit` level and above, it reads more detail, including teams and direct collaborators.
6. It calculates the percentages and writes the files. The collector result lists anything it could not read and why.

Admins are the organization's owners and the members with an organization role based on admin, such as All-repository admin. When the base permission for members is admin, every member counts as an admin.

At `audit`, reading teams and repository access takes two extra API calls per team, one per repository, and one per organization role that gives access to every repository. Long lists take more.

## Authentication

We recommend a GitHub App. It is not tied to one person's account and has higher rate limits. You can also use a `GITHUB_TOKEN`, which can be an App installation token or a classic personal access token.

See [Configuration](configuration.md) for setup instructions.
