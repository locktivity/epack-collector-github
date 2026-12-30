package collector

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/locktivity/epack-collector-github/internal/github"
	"github.com/locktivity/epack/componentsdk"
)

// repositoryAccessAt collects the detailed artifact of an organization with
// two in-scope repositories and one excluded, and returns the repository
// access surface with the run's gaps on it by pointer.
func repositoryAccessAt(t *testing.T, mock *mockGitHubClient) (*RepositoryAccess, map[string]componentsdk.Gap) {
	t.Helper()
	for _, name := range []string{"api", "web", "scratch"} {
		repo := github.Repository{Name: name}
		repo.Owner.Login = "org"
		mock.repositories = append(mock.repositories, repo)
	}
	rec := &componentsdk.Recorder{}
	posture, err := NewWithClient(Config{
		Organization: "org", ExcludePatterns: []string{"scratch"}, CollectDetails: true, Recorder: rec,
	}, mock).Collect(t.Context(), componentsdk.LevelAudit)
	if err != nil {
		t.Fatal(err)
	}
	gaps := map[string]componentsdk.Gap{}
	for _, g := range rec.Gaps() {
		if g.Path == DetailedPath {
			gaps[g.Pointer] = g
		}
	}
	return posture.RepositoryAccess, gaps
}

var errAccessRead = componentsdk.CodeError(componentsdk.CodeVendorError, errors.New("server error"))

// One team's failed read leaves out that team's list alone, as null beside
// the other team's empty one.
func TestATeamsFailedReadLeavesOutItsListAlone(t *testing.T) {
	a, gaps := repositoryAccessAt(t, &mockGitHubClient{
		teams:          []github.Team{{Slug: "platform", Name: "Platform"}, {Slug: "design", Name: "Design"}},
		teamMembersErr: map[string]error{"platform": errAccessRead},
		teamRepos: map[string][]github.TeamRepository{
			"platform": {{Repository: "org/api", Role: "write"}, {Repository: "org/scratch", Role: "admin"}},
		},
		teamReposErr: map[string]error{"design": errAccessRead},
	})
	if a.TeamCount == nil || *a.TeamCount != 2 || len(a.PerTeam) != 2 {
		t.Fatalf("teams = %+v", a)
	}
	platform, design := a.PerTeam[0], a.PerTeam[1]
	if platform.Members != nil || len(platform.Repositories) != 1 || platform.Repositories[0].Repository != "org/api" {
		t.Errorf("platform = %+v, want null members and only the in-scope repository", platform)
	}
	if design.Members == nil || design.Repositories != nil {
		t.Errorf("design = %+v, want empty members and null repositories", design)
	}
	for _, pointer := range []string{"/repository_access/per_team/0/members", "/repository_access/per_team/1/repositories"} {
		if gaps[pointer].Code != componentsdk.CodeVendorError {
			t.Errorf("gap at %s = %+v, want vendor_error", pointer, gaps[pointer])
		}
		delete(gaps, pointer)
	}
	for pointer := range gaps {
		if strings.HasPrefix(pointer, "/repository_access/per_team") {
			t.Errorf("unexpected gap at %s", pointer)
		}
	}
}

// A repository whose collaborators could not be listed would make the rows
// read as everyone added to a repository.
func TestAFailedRepositoryLeavesOutTheDirectCollaborators(t *testing.T) {
	a, gaps := repositoryAccessAt(t, &mockGitHubClient{
		collaborators:    map[string][]github.Collaborator{"org/api": {{Login: "alice", Role: "admin"}}},
		collaboratorsErr: map[string]error{"org/web": errAccessRead},
	})
	if a.DirectCollaboratorCount != nil || a.DirectCollaborators != nil {
		t.Errorf("direct collaborators = %v %+v, want both left out", a.DirectCollaboratorCount, a.DirectCollaborators)
	}
	for _, pointer := range []string{"/repository_access/direct_collaborator_count", "/repository_access/direct_collaborators"} {
		if g := gaps[pointer]; g.Status != componentsdk.GapPartial || g.Unmeasured != 1 {
			t.Errorf("gap at %s = %+v, want partial with 1 unmeasured", pointer, g)
		}
	}
}

// Without the repository list no one can say which of a team's repositories
// are in scope, and the members are still read.
func TestTeamsWithoutTheRepositoryList(t *testing.T) {
	a, gaps := repositoryAccessAt(t, &mockGitHubClient{
		repositoriesErr: errAccessRead,
		teams:           []github.Team{{Slug: "platform", Name: "Platform"}},
		teamMembers:     map[string][]github.TeamMember{"platform": {{Login: "alice", Role: "member"}}},
	})
	if len(a.PerTeam) != 1 || len(a.PerTeam[0].Members) != 1 || a.PerTeam[0].Repositories != nil {
		t.Errorf("teams = %+v, want the members and null repositories", a.PerTeam)
	}
	for _, pointer := range []string{"/repository_access/per_team/0/repositories", "/repository_access/direct_collaborators"} {
		if gaps[pointer].Code != componentsdk.CodeVendorError {
			t.Errorf("gap at %s = %+v, want vendor_error", pointer, gaps[pointer])
		}
	}
}

// A list that reached its cap may hold more, so its count is left null and
// the rows read are marked.
func TestRepositoryAccessAtTheCaps(t *testing.T) {
	a, _ := repositoryAccessAt(t, &mockGitHubClient{
		teams:             []github.Team{{Slug: "platform", Name: "Platform"}},
		teamsMore:         true,
		teamListsMore:     true,
		collaborators:     map[string][]github.Collaborator{"org/api": {{Login: "alice", Role: "admin"}}},
		collaboratorsMore: true,
	})
	if a.TeamCount != nil || a.DirectCollaboratorCount != nil || !a.Truncated {
		t.Errorf("counts %v and %v, truncated %t; want null counts and truncated", a.TeamCount, a.DirectCollaboratorCount, a.Truncated)
	}
	if len(a.PerTeam) != 1 || !a.PerTeam[0].Truncated || len(a.DirectCollaborators) != 1 {
		t.Errorf("rows = %+v, want the rows read, with the team marked", a)
	}
}

// The direct collaborator rows stop at the cap and keep the admins.
func TestDirectCollaboratorsKeepAdminsAtTheCap(t *testing.T) {
	people := make([]github.Collaborator, CollaboratorsCap, CollaboratorsCap+1)
	for i := range people {
		people[i] = github.Collaborator{Login: "reader", Role: "read"}
	}
	people = append(people, github.Collaborator{Login: "zed", Role: "admin"})
	a, _ := repositoryAccessAt(t, &mockGitHubClient{collaborators: map[string][]github.Collaborator{"org/api": people}})
	if len(a.DirectCollaborators) != CollaboratorsCap || a.DirectCollaborators[0].Login != "zed" || a.TruncatedDropped != 1 || !a.Truncated {
		t.Errorf("%d rows from %+v, dropped %d, truncated %t; want the cap, the admin first, and 1 dropped",
			len(a.DirectCollaborators), a.DirectCollaborators[0], a.TruncatedDropped, a.Truncated)
	}
	if a.DirectCollaboratorCount == nil || *a.DirectCollaboratorCount != CollaboratorsCap+1 {
		t.Errorf("direct_collaborator_count = %v, want every grant", a.DirectCollaboratorCount)
	}
}

// A role no one holds has an empty list, and one whose holders could not be
// read has null, with a gap that says why.
func TestRepositoryRoleHolders(t *testing.T) {
	roles := []github.OrgRole{{ID: 1, Name: "all_repo_admin", BaseRole: "admin"}, {ID: 2, Name: "Auditor"}, {ID: 3, Name: "all_repo_read", BaseRole: "read"}}
	a, _ := repositoryAccessAt(t, &mockGitHubClient{orgRoles: roles, roleUsers: map[int64][]string{1: {"alice"}}})
	got, err := json.Marshal(a.OrganizationRoles)
	if want := `[{"name":"all_repo_admin","base_role":"admin","holders":["alice"]},{"name":"all_repo_read","base_role":"read","holders":[]}]`; err != nil || string(got) != want {
		t.Errorf("organization_roles = %s, want %s", got, want)
	}

	a, gaps := repositoryAccessAt(t, &mockGitHubClient{orgRoles: roles, roleUsersMore: true})
	if len(a.OrganizationRoles) != 2 || a.OrganizationRoles[1].Holders != nil {
		t.Errorf("organization_roles = %+v, want null holders", a.OrganizationRoles)
	}
	if g := gaps["/repository_access/organization_roles/1/holders"]; g.Code != componentsdk.CodeTooLarge {
		t.Errorf("gap = %+v, want too_large", g)
	}
}

// The roles and the admin role's holders also feed the access file, and
// each is read once.
func TestRolesReadOnceForBothArtifacts(t *testing.T) {
	mock := richMock()
	mock.orgRoles = []github.OrgRole{{ID: 1, Name: "all_repo_admin", BaseRole: "admin"}, {ID: 2, Name: "all_repo_write", BaseRole: "write"}}
	c := NewWithClient(Config{Organization: "test-org", CollectAccess: true, CollectDetails: true}, mock)
	if _, err := c.Collect(t.Context(), componentsdk.LevelAudit); err != nil {
		t.Fatal(err)
	}
	if mock.orgRolesReads != 1 || len(mock.roleUsersReads) != 2 {
		t.Errorf("read the roles %d times and the holders of %v, want one read of each", mock.orgRolesReads, mock.roleUsersReads)
	}
}
