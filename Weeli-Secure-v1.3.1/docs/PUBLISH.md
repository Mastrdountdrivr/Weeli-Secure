# Publish the portfolio

## Option A — automated Windows publisher

1. Install [Git for Windows](https://git-scm.com/download/win) and [GitHub CLI](https://cli.github.com/) if needed.
2. Extract a fresh copy of the portfolio package and review files for personal information or secrets. Do not put credentials or private network details into this public project.
3. Double-click `publish-github.bat`. If GitHub CLI is not signed in, authorize it in your browser under your own account.
4. Verify the repository owner and public visibility shown in the terminal. Type PUBLISH, review staged files, and type CONFIRM to create and push the new public repository.
5. The launcher sets the description, live demo homepage and topics. It refuses to overwrite an existing repository. The final repository URL will be printed. If any step errors, check GitHub first before retrying or uploading manually.
6. Open your GitHub profile and select Customize your pins → Weeli-Secure → Save.
7. The README contains the dashboard screenshot, public demo, setup guide and test evidence. Verify the PC and iPhone setup personally before describing it as demonstrated.

The script requires your own GitHub account authorization. It was checked for syntax and command format; it cannot be end-to-end tested against your account by the development environment.

## Option B — manual browser upload

1. Visit https://github.com/new and enter Weeli-Secure; use public visibility for a portfolio.
2. Leave automatic README and .gitignore unchecked because both are included. Create the repository.
3. Choose uploading an existing file, then drag the extracted **contents** (not just a ZIP) into GitHub. Commit them.
4. In the About section, set the description, homepage and topics from REPOSITORY_ABOUT.md.
5. Pin it on your GitHub profile.

Official references: https://cli.github.com/manual/gh_repo_create and https://cli.github.com/manual/gh_repo_edit
