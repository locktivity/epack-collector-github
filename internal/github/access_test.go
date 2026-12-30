package github

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/locktivity/epack/componentsdk"
)

// accessServer answers each path with its body, and fails the test on any
// other request.
func accessServer(t *testing.T, answers map[string]string) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := answers[r.URL.RequestURI()]
		if !ok {
			t.Errorf("unexpected request: %s", r.URL)
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return NewClientWithHTTP(server.Client(), server.URL)
}

func TestRepositoryAccessLists(t *testing.T) {
	ctx := context.Background()
	c := accessServer(t, map[string]string{
		"/orgs/org/teams?per_page=100":                                 `[{"slug":"engineering","name":"Engineering","parent":null},{"slug":"platform","name":"Platform","parent":{"slug":"engineering"}}]`,
		"/orgs/org/teams/platform/members?per_page=100":                `[{"login":"alice","role":"maintainer","inherited":false},{"login":"bob","role":"member","inherited":true}]`,
		"/orgs/org/teams/platform/repos?per_page=100":                  `[{"full_name":"org/api","role_name":"write"}]`,
		"/repos/org/api/collaborators?affiliation=direct&per_page=100": `[{"login":"carol","role_name":"Release manager"}]`,
	})
	teams, _, err := c.ListTeams(ctx, "org")
	if want := []Team{{Slug: "engineering", Name: "Engineering"}, {Slug: "platform", Name: "Platform", Parent: "engineering"}}; err != nil || !slices.Equal(teams, want) {
		t.Errorf("teams = %+v, %v; want %+v", teams, err, want)
	}
	members, _, err := c.ListTeamMembers(ctx, "org", "platform")
	if want := []TeamMember{{Login: "alice", Role: "maintainer"}, {Login: "bob", Role: "member", Inherited: true}}; err != nil || !slices.Equal(members, want) {
		t.Errorf("members = %+v, %v; want %+v", members, err, want)
	}
	repos, _, err := c.ListTeamRepositories(ctx, "org", "platform")
	if want := []TeamRepository{{Repository: "org/api", Role: "write"}}; err != nil || !slices.Equal(repos, want) {
		t.Errorf("repositories = %+v, %v; want %+v", repos, err, want)
	}
	people, _, err := c.ListDirectCollaborators(ctx, "org", "api")
	if want := []Collaborator{{Login: "carol", Role: "Release manager"}}; err != nil || !slices.Equal(people, want) {
		t.Errorf("collaborators = %+v, %v; want %+v", people, err, want)
	}
}

// An item that lacks a field the collector writes makes the list invalid,
// rather than a person with no role or a team with no parent.
func TestRepositoryAccessListsNeedEveryField(t *testing.T) {
	ctx := context.Background()
	const teams, members = "/orgs/org/teams?per_page=100", "/orgs/org/teams/platform/members?per_page=100"
	const repos, direct = "/orgs/org/teams/platform/repos?per_page=100", "/repos/org/api/collaborators?affiliation=direct&per_page=100"
	for _, tc := range []struct{ path, body string }{
		{teams, `[{"slug":"platform","parent":null}]`},
		{teams, `[{"slug":"platform","name":"Platform"}]`},
		{teams, `[{"slug":"platform","name":"Platform","parent":{"name":"Engineering"}}]`},
		{members, `[{"login":"alice","inherited":false}]`},
		{members, `[{"login":"alice","role":"member"}]`},
		{repos, `[{"full_name":"org/api"}]`},
		{repos, `[{"role_name":"write"}]`},
		{direct, `[{"login":"alice"}]`},
		{direct, `[{"login":"alice","role_name":5}]`},
	} {
		c := accessServer(t, map[string]string{tc.path: tc.body})
		var err error
		switch tc.path {
		case teams:
			_, _, err = c.ListTeams(ctx, "org")
		case members:
			_, _, err = c.ListTeamMembers(ctx, "org", "platform")
		case repos:
			_, _, err = c.ListTeamRepositories(ctx, "org", "platform")
		case direct:
			_, _, err = c.ListDirectCollaborators(ctx, "org", "api")
		}
		if got := componentsdk.Classify(err); got != componentsdk.CodeInvalidResponse {
			t.Errorf("%s: %v (code %q), want invalid_response", tc.body, err, got)
		}
	}
}

// A team's slug is a name, so the per-request rows replace it.
func TestTemplateRouteReplacesTheTeam(t *testing.T) {
	for path, want := range map[string]string{
		"/orgs/acme/teams":                  "/orgs/{org}/teams",
		"/orgs/acme/teams/platform/members": "/orgs/{org}/teams/{team}/members",
		"/orgs/acme/teams/platform/repos":   "/orgs/{org}/teams/{team}/repos",
	} {
		if got := TemplateRoute(path); got != want {
			t.Errorf("TemplateRoute(%q) = %q, want %q", path, got, want)
		}
	}
}
