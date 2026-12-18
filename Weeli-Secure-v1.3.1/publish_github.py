"""Create a new public GitHub portfolio repository after explicit local approval."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
NAME = "Weeli-Secure"
DESCRIPTION = "Defensive cybersecurity toolkit with password strength analysis, phishing URL indicators, passive website security checks and private desktop-to-mobile access."
HOMEPAGE = "https://weeli-secure.dynamicbear513.chatgpt.site"
TOPICS = "cybersecurity,python,javascript,soc-analyst,phishing-detection,password-security,security-scanner,network-security,tailscale,ssl-tls,security-tools"
FILES = ["README.md", "START_HERE.txt", "TEST_RESULTS.txt", ".gitignore", "server.py",
         "scanner.py", "reputation.py", "remote_access.py", "start.bat", "start-iphone.bat",
         "start-remote.bat", "static", "tests", "docs", "screenshots", "publish_github.py", "publish-github.bat"]

def run(*args, capture=False, check=True):
    return subprocess.run(args, cwd=ROOT, text=True, capture_output=capture, check=check)

def main():
    if not shutil.which("git") or not shutil.which("gh"):
        print("Install Git and GitHub CLI first, then reopen this launcher.")
        print("https://git-scm.com/download/win")
        print("https://cli.github.com/")
        return 1
    if (ROOT/".git").exists() or run("git","rev-parse","--is-inside-work-tree",capture=True,check=False).returncode == 0:
        print("This folder is already in a Git working tree. Use a fresh extracted copy.")
        return 1
    if any(not (ROOT/path).exists() for path in FILES):
        print("Project is incomplete. Extract the full archive before publishing.")
        return 1
    if run("gh","auth","status","--hostname","github.com",capture=True,check=False).returncode != 0:
        print("Sign in through GitHub's official browser authorization. Never send your token to anyone.")
        run("gh","auth","login","--hostname","github.com","--git-protocol","https","--web")
    user=json.loads(run("gh","api","--hostname","github.com","user",capture=True).stdout)
    login=user["login"]
    repo=f"{login}/{NAME}"
    print(f"\nSigned in as: {login}\nNew PUBLIC repository: https://github.com/{repo}")
    print("The project files, screenshots and sample test evidence will be visible to everyone.")
    print("No existing repository will be overwritten. Review the files before continuing.")
    if input("Type PUBLISH to create it: ").strip() != "PUBLISH":
        print("Canceled; no repository created.")
        return 0
    if run("gh","repo","view",repo,capture=True,check=False).returncode==0:
        print("Repository already exists. Stopping without changing it.")
        return 1
    run("git","init","-b","main")
    run("git","config","--local","user.name",login)
    run("git","config","--local","user.email",f'{user["id"]}+{login}@users.noreply.github.com')
    run("git","add","--",*FILES)
    run("git","diff","--cached","--stat")
    if input("Review staged files above. Type CONFIRM to commit and publish publicly: ").strip()!="CONFIRM":
        print("Canceled before publication. Extract a fresh copy to retry.")
        return 0
    run("git","commit","-m","Initial release of Weeli-Secure cybersecurity toolkit")
    run("gh","auth","setup-git","--hostname","github.com")
    run("gh","repo","create",repo,"--public","--source=.","--remote=origin","--push",
        "--description",DESCRIPTION,"--homepage",HOMEPAGE)
    topics=run("gh","repo","edit",repo,"--add-topic",TOPICS,check=False)
    if topics.returncode:
        print("Repository published; topic update failed. Add topics manually from About settings.")
    print(f"\nRepository: https://github.com/{repo}")
    print("Open your GitHub profile > Customize your pins > Weeli-Secure > Save.")
    return 0

if __name__=="__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError:
        print("Publishing stopped after a command failed. Check GitHub for any repository that may already have been created before retrying. No overwrite or force push will be attempted.")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nStopped. Check GitHub for any completed changes before retrying.")
        sys.exit(1)
