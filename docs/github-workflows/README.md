# GitHub Actions Workflow Templates

These workflow files (`ci.yml` and `cck-pr-guardian.yml`) are stored here as ready-to-use templates instead of directly under `.github/workflows/`.

**Why:** GitHub OAuth connections without the `workflow` permission scope (including standard AI Studio GitHub push tokens) reject commits touching `.github/workflows/*`, causing push errors such as `Request contains an invalid argument`.

**To enable them on GitHub:** Copy both files into `.github/workflows/` directly on GitHub (via the GitHub web UI, GitHub CLI, or a local git push authenticated with a token that includes the `workflow` scope).
