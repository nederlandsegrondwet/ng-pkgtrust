package signals

import (
	"fmt"

	"github.com/nederlandsegrondwet/ng-pkgtrust/internal/pkg"
)

// CheckRepository flags packages without a reachable source repository.
func CheckRepository(p *pkg.Package) Result {
	if p.Repository == "" {
		return flag(Repository, 1.0, "no source repository linked")
	}
	repo, valid := pkg.ParseRepo(p.Repository)
	if !valid {
		return flag(Repository, 0.8, fmt.Sprintf("repository link is not a usable URL: %s", truncate(p.Repository, maxCommandLen)))
	}
	switch p.RepoStatus {
	case pkg.RepoNotFound:
		return flag(Repository, 1.0, fmt.Sprintf("repository %s does not exist or is private", repo.URL()))
	case pkg.RepoArchived:
		return flag(Repository, 0.3, fmt.Sprintf("repository %s is archived", repo.URL()))
	case pkg.RepoOK:
		return ok(Repository, repo.URL())
	default:
		return ok(Repository, repo.URL()+" (not verified)")
	}
}
