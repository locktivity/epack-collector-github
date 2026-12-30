package collector

import (
	"github.com/locktivity/epack-collector-github/internal/github"
)

// Caps on the rows of the repository access lists.
const (
	TeamsCap         = 5000
	CollaboratorsCap = 10000
)

// RepositoryAccess is how people have access to the in-scope repositories
// besides owning the organization and the members' base permission: through
// a team, added to a repository directly, or by holding an organization
// role (audit+). Each count is nil when its list could not be read in full.
type RepositoryAccess struct {
	TeamCount               *int                    `json:"team_count"`
	PerTeam                 []TeamRow               `json:"per_team,omitempty"`
	DirectCollaboratorCount *int                    `json:"direct_collaborator_count"`
	DirectCollaborators     []DirectCollaboratorRow `json:"direct_collaborators,omitempty"`
	OrganizationRoles       []RepositoryRoleRow     `json:"organization_roles,omitempty"`
	Truncated               bool                    `json:"truncated,omitempty"`
	TruncatedDropped        int                     `json:"truncated_dropped,omitempty"`
}

// TeamRow is one team. Members and Repositories are nil when they could not
// be read, and empty for a team with none. Truncated marks a team with more
// of either than github.AccessFetchCap.
type TeamRow struct {
	Slug         string              `json:"slug"`
	Name         string              `json:"name"`
	Parent       string              `json:"parent,omitempty"`
	Members      []TeamMemberRow     `json:"members"`
	Repositories []TeamRepositoryRow `json:"repositories"`
	Truncated    bool                `json:"truncated,omitempty"`
}

// TeamMemberRow is one member of a team.
type TeamMemberRow struct {
	Login     string `json:"login"`
	Role      string `json:"role"`
	Inherited bool   `json:"inherited"`
}

// TeamRepositoryRow is one in-scope repository a team has access to.
type TeamRepositoryRow struct {
	Repository string `json:"repository"`
	Role       string `json:"role"`
}

// DirectCollaboratorRow is one person added to a repository directly. Role
// is their highest role on it from any source.
type DirectCollaboratorRow struct {
	Repository string `json:"repository"`
	Login      string `json:"login"`
	Role       string `json:"role"`
}

// RepositoryRoleRow is one organization role that grants a repository role
// on every repository. Holders is nil when they could not be read.
type RepositoryRoleRow struct {
	Name     string   `json:"name"`
	BaseRole string   `json:"base_role"`
	Holders  []string `json:"holders"`
}

// collectRepositoryAccess gathers the teams with their members and
// repositories, the direct collaborators of each repository, and the holders
// of each organization role with a repository role.
func (c *Collector) collectRepositoryAccess(p *collectionPass) {
	a := &RepositoryAccess{}
	p.posture.RepositoryAccess = a
	c.collectTeams(p, a)
	c.collectDirectCollaborators(p, a)
	c.collectRepositoryRoles(p, a)
}

func (c *Collector) collectTeams(p *collectionPass, a *RepositoryAccess) {
	teams, more, err := c.client.ListTeams(p.ctx, p.org)
	if err != nil {
		c.gaps.leaveOut(err, "/repository_access/team_count", "/repository_access/per_team")
		return
	}
	if !more {
		a.TeamCount = ptr(len(teams))
	}
	kept, dropped, truncated := Truncate(teams, TeamsCap, func(x, y github.Team) bool { return x.Slug < y.Slug })
	a.Truncated = a.Truncated || more || truncated
	a.TruncatedDropped += dropped

	inScope := map[string]bool{}
	for _, r := range p.metrics.repos.included {
		inScope[r.Owner.Login+"/"+r.Name] = true
	}
	for i, team := range kept {
		row := TeamRow{Slug: team.Slug, Name: team.Name, Parent: team.Parent}
		members, cut, err := c.client.ListTeamMembers(p.ctx, p.org, team.Slug)
		if err != nil {
			c.gaps.leaveOut(err, rowPointer("/repository_access/per_team", i, "members"))
		} else {
			row.Members, row.Truncated = make([]TeamMemberRow, 0, len(members)), cut
			for _, m := range members {
				row.Members = append(row.Members, TeamMemberRow{Login: m.Login, Role: m.Role, Inherited: m.Inherited})
			}
		}
		if !c.reposUnknown(p, rowPointer("/repository_access/per_team", i, "repositories")) {
			repos, cut, err := c.client.ListTeamRepositories(p.ctx, p.org, team.Slug)
			if err != nil {
				c.gaps.leaveOut(err, rowPointer("/repository_access/per_team", i, "repositories"))
			} else {
				row.Repositories, row.Truncated = []TeamRepositoryRow{}, row.Truncated || cut
				for _, r := range repos {
					if inScope[r.Repository] {
						row.Repositories = append(row.Repositories, TeamRepositoryRow{Repository: r.Repository, Role: r.Role})
					}
				}
			}
		}
		a.PerTeam = append(a.PerTeam, row)
	}
}

func (c *Collector) collectDirectCollaborators(p *collectionPass, a *RepositoryAccess) {
	pointers := []string{"/repository_access/direct_collaborator_count", "/repository_access/direct_collaborators"}
	if c.reposUnknown(p, pointers...) {
		return
	}
	var rows []DirectCollaboratorRow
	failed, more := perRepoFailures{}, false
	for _, r := range p.metrics.repos.included {
		people, cut, err := c.client.ListDirectCollaborators(p.ctx, r.Owner.Login, r.Name)
		if err != nil {
			failed.add(err)
			continue
		}
		more = more || cut
		for _, person := range people {
			rows = append(rows, DirectCollaboratorRow{Repository: r.Owner.Login + "/" + r.Name, Login: person.Login, Role: person.Role})
		}
	}
	if failed.count > 0 {
		c.gaps.partial(failed.count, failed.err, pointers...)
		return
	}
	if !more {
		a.DirectCollaboratorCount = ptr(len(rows))
	}
	kept, dropped, truncated := Truncate(rows, CollaboratorsCap, func(x, y DirectCollaboratorRow) bool {
		// Admins first: on cap-hit the widest access sticks.
		if (x.Role == "admin") != (y.Role == "admin") {
			return x.Role == "admin"
		}
		if x.Repository != y.Repository {
			return x.Repository < y.Repository
		}
		return x.Login < y.Login
	})
	a.DirectCollaborators = kept
	a.Truncated = a.Truncated || more || truncated
	a.TruncatedDropped += dropped
}

func (c *Collector) collectRepositoryRoles(p *collectionPass, a *RepositoryAccess) {
	roles, err := c.readRoles(p.ctx, p.metrics)
	if err != nil {
		c.gaps.leaveOut(err, "/repository_access/organization_roles")
		return
	}
	for _, role := range roles {
		if role.BaseRole == "" {
			continue
		}
		row := RepositoryRoleRow{Name: role.Name, BaseRole: role.BaseRole}
		logins, err := c.readRoleHolders(p.ctx, p.metrics, role.ID)
		if err != nil {
			c.gaps.leaveOut(err, rowPointer("/repository_access/organization_roles", len(a.OrganizationRoles), "holders"))
		} else {
			row.Holders = append([]string{}, logins...)
		}
		a.OrganizationRoles = append(a.OrganizationRoles, row)
	}
}
