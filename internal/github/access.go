package github

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
)

// AccessFetchCap bounds how many members or repositories of one team, or
// direct collaborators of one repository, a list reads. A list that reaches
// it comes back marked as possibly holding more.
const AccessFetchCap = 5000

// Team is one of an organization's teams. Parent is the slug of the team it
// is nested under, or "" for a top-level team.
type Team struct {
	Slug   string
	Name   string
	Parent string
}

// TeamMember is a member of a team with their team role, member or
// maintainer. Inherited marks a member of one of its child teams, whom
// GitHub lists on the parent too.
type TeamMember struct {
	Login     string `json:"login"`
	Role      string `json:"role"`
	Inherited bool   `json:"inherited"`
}

// TeamRepository is a repository a team has access to, as owner/name, with
// the repository role the team has on it.
type TeamRepository struct {
	Repository string `json:"full_name"`
	Role       string `json:"role_name"`
}

// Collaborator is a person with access to a repository. Role is the highest
// repository role they have on it from any source, since GitHub does not say
// which source gave it.
type Collaborator struct {
	Login string `json:"login"`
	Role  string `json:"role_name"`
}

// ListTeams lists the organization's teams, up to InventoryFetchCap, and
// whether the list reached it. Requires members:read.
func (c *Client) ListTeams(ctx context.Context, org string) ([]Team, bool, error) {
	type item struct {
		Slug   string `json:"slug"`
		Name   string `json:"name"`
		Parent *struct {
			Slug string `json:"slug"`
		} `json:"parent"`
	}
	items, more, err := listOf[item](ctx, c, "github.teams.list", fmt.Sprintf("/orgs/%s/teams?per_page=100", org),
		InventoryFetchCap, itemCheck("a team", []string{"slug", "name"}, "parent"))
	if err != nil {
		return nil, false, err
	}
	teams := make([]Team, 0, len(items))
	for _, t := range items {
		team := Team{Slug: t.Slug, Name: t.Name}
		if t.Parent != nil {
			if t.Parent.Slug == "" {
				return nil, false, invalidResponse("lists a team whose parent has no slug")
			}
			team.Parent = t.Parent.Slug
		}
		teams = append(teams, team)
	}
	return teams, more, nil
}

// ListTeamMembers lists a team's members, those of its child teams
// included, up to AccessFetchCap, and whether the list reached it. Requires
// members:read.
func (c *Client) ListTeamMembers(ctx context.Context, org, team string) ([]TeamMember, bool, error) {
	return listOf[TeamMember](ctx, c, "github.team_members.list", fmt.Sprintf("/orgs/%s/teams/%s/members?per_page=100", org, url.PathEscape(team)),
		AccessFetchCap, itemCheck("a team member", []string{"login", "role", "inherited"}))
}

// ListTeamRepositories lists the repositories a team has access to, up to
// AccessFetchCap, and whether the list reached it. Requires members:read.
func (c *Client) ListTeamRepositories(ctx context.Context, org, team string) ([]TeamRepository, bool, error) {
	return listOf[TeamRepository](ctx, c, "github.team_repositories.list", fmt.Sprintf("/orgs/%s/teams/%s/repos?per_page=100", org, url.PathEscape(team)),
		AccessFetchCap, itemCheck("a team repository", []string{"full_name", "role_name"}))
}

// ListDirectCollaborators lists the people added to a repository
// directly, organization members and outside collaborators, up to
// AccessFetchCap, and whether the list reached it. Requires metadata:read.
func (c *Client) ListDirectCollaborators(ctx context.Context, owner, repo string) ([]Collaborator, bool, error) {
	return listOf[Collaborator](ctx, c, "github.direct_collaborators.list", fmt.Sprintf("/repos/%s/%s/collaborators?affiliation=direct&per_page=100", owner, repo),
		AccessFetchCap, itemCheck("a collaborator", []string{"login", "role_name"}))
}

// listOf is getPagedRaw with each item decoded as a T.
func listOf[T any](ctx context.Context, c *Client, op, firstPath string, maxItems int, check func(json.RawMessage) error) ([]T, bool, error) {
	raw, more, err := c.getPagedRaw(ctx, op, firstPath, maxItems, check)
	if err != nil {
		return nil, false, err
	}
	out := make([]T, 0, len(raw))
	for _, r := range raw {
		var item T
		if err := json.Unmarshal(r, &item); err != nil {
			return nil, false, invalidResponse("%s: decoding an item: %w", trimQuery(firstPath), err)
		}
		out = append(out, item)
	}
	return out, more, nil
}
