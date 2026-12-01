
import re
from pathlib import Path
from git import Repo, InvalidGitRepositoryError
from security.masking import mask_value


# ==========================================
# LEAKLENS - GIT HISTORY SCANNER
# ==========================================

MAX_COMMITS = 100
MAX_FILE_SIZE = 1024 * 1024

# Patterns for detecting exposed secrets
SECRET_PATTERNS = {
    "API Key": re.compile(
        r'''(?i)\bapi[_-]?key\s*[:=]\s*["']([^"']{8,})["']'''
    ),

    "Password": re.compile(
        r'''(?i)\bpassword\s*[:=]\s*["']([^"']{4,})["']'''
    ),

    "Secret Token": re.compile(
        r'''(?i)\b(?:access[_-]?token|secret[_-]?token)\s*[:=]\s*["']([^"']{8,})["']'''
    ),

    "Database Credential": re.compile(
        r'''(?i)\bdb[_-]?password\s*[:=]\s*["']([^"']{4,})["']'''
    )
}


def scan_git_history(repository_path):
    """Scan recent Git commits for historical secrets."""

    repository_path = Path(repository_path)

    findings = []
    seen = set()

    try:

        repo = Repo(repository_path, search_parent_directories=True)

        if repo.bare:
            print("Cannot scan a bare repository.")
            return []

        commits = list(
            repo.iter_commits(max_count=MAX_COMMITS)
        )

        for commit in commits:

            for changed_file in commit.stats.files:

                try:

                    blob = commit.tree / changed_file

                    if blob.type != "blob":
                        continue

                    if blob.size > MAX_FILE_SIZE:
                        continue

                    if blob.size == 0:
                        continue

                    content = blob.data_stream.read().decode(
                        "utf-8",
                        errors="ignore"
                    )

                    for secret_type, pattern in SECRET_PATTERNS.items():

                        for match in pattern.finditer(content):

                            secret = match.group(1)

                            fingerprint = (
                                changed_file,
                                secret_type,
                                secret
                            )

                            if fingerprint in seen:
                                continue

                            seen.add(fingerprint)

                            findings.append({

                                "type": "Historical " + secret_type,

                                "severity": "Critical",

                                "file": changed_file,

                                "commit": commit.hexsha[:12],

                                "author": str(commit.author),

                                "date": commit.committed_datetime.isoformat(),

                                "masked_value": mask_value(secret),

                                "recommendation": (
                                    "Treat this credential as exposed. "
                                    "Rotate it if real, remove it from "
                                    "repository history, and review access."
                                )
                            })

                except Exception as file_error:

                    print(
                        f"Could not inspect {changed_file}: {file_error}"
                    )

        return findings

    except (InvalidGitRepositoryError, Exception) as error:

        print("Git scanning error:", error)
        return []


# ==========================================
# TEST GIT HISTORY SCANNER
# ==========================================

if __name__ == "__main__":

    repo_path = input(
        "Enter Git repository path: "
    ).strip().strip('"')

    results = scan_git_history(repo_path)

    print("\n===== LEAKLENS GIT HISTORY REPORT =====")

    for finding in results:

        print("\nType:", finding["type"])
        print("Severity:", finding["severity"])
        print("File:", finding["file"])
        print("Commit:", finding["commit"])
        print("Author:", finding["author"])
        print("Date:", finding["date"])
        print("Detected:", finding["masked_value"])
        print("Recommendation:", finding["recommendation"])

        print("-" * 45)

    print("\nTotal historical findings:", len(results))
