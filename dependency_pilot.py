"""
Dependency risk pilot
Do popular Python packages depend on projects with weaker security practices?

For each package in PACKAGES, this script:
  1. finds its current version on deps.dev
  2. lists every package that version depends on (direct and indirect)
  3. finds the GitHub repo behind each of those packages
  4. looks up that repo's OpenSSF Scorecard results
It saves one row per (package, dependency) pair to results.csv,
which you can open in Excel or Google Sheets.

Run it with:  python3 dependency_pilot.py   (Windows: python dependency_pilot.py)
It needs no extra installs, only an internet connection.
"""

import csv
import json
import time
import urllib.error
import urllib.parse
import urllib.request

# 20 popular Python libraries and frameworks that have dependencies
PACKAGES = [
    "boto3", "requests", "cryptography", "pydantic", "flask",
    "django", "fastapi", "httpx", "pandas", "matplotlib",
    "scikit-learn", "sqlalchemy", "aiohttp", "pytest", "sphinx",
    "black", "uvicorn", "celery", "scrapy", "rich",
]

# Every Scorecard check, in the order the columns will appear
CHECKS = [
    "Binary-Artifacts", "Branch-Protection", "CI-Tests", "CII-Best-Practices",
    "Code-Review", "Contributors", "Dangerous-Workflow", "Dependency-Update-Tool",
    "Fuzzing", "License", "Maintained", "Packaging", "Pinned-Dependencies",
    "SAST", "Security-Policy", "Signed-Releases", "Token-Permissions", "Vulnerabilities",
]

API = "https://api.deps.dev/v3"


def get_json(url):
    """Download a URL and return its JSON as a Python dictionary, or None if it fails."""
    time.sleep(0.2)  # a short pause between requests, to be polite to the service
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            return json.loads(response.read())
    except (urllib.error.URLError, TimeoutError) as error:
        print("   could not fetch", url, "-", error)
        return None


def quote(text):
    """Make text safe to put inside a URL (for example, '/' becomes '%2F')."""
    return urllib.parse.quote(text, safe="")


def recent_versions(package):
    """Step 1: list versions to try, starting with the default (usually the latest),
    then the next most recent ones in case deps.dev hasn't analysed the newest yet."""
    data = get_json(f"{API}/systems/pypi/packages/{quote(package)}")
    if data is None:
        return []
    versions = data.get("versions", [])
    default = [v["versionKey"]["version"] for v in versions if v.get("isDefault")]
    # Newest first, by publication date
    newest = sorted(versions, key=lambda v: v.get("publishedAt", ""), reverse=True)
    others = [v["versionKey"]["version"] for v in newest
              if not v.get("isDefault") and not v.get("isDeprecated")]
    return default + others[:3]  # the default plus up to 3 fallbacks


def dependencies(package, version):
    """Step 2: list the package itself plus everything it depends on."""
    url = f"{API}/systems/pypi/packages/{quote(package)}/versions/{quote(version)}:dependencies"
    data = get_json(url)
    if data is None:
        return []
    found = []
    for node in data.get("nodes", []):
        found.append({
            "name": node["versionKey"]["name"],
            "version": node["versionKey"]["version"],
            "relation": node["relation"],  # SELF, DIRECT or INDIRECT
        })
    return found


version_cache = {}  # remembers answers, so each package is only looked up once


def repo_and_advisories(package, version):
    """Step 3: find a package version's source repo and its number of known advisories."""
    key = (package, version)
    if key not in version_cache:
        data = get_json(f"{API}/systems/pypi/packages/{quote(package)}/versions/{quote(version)}")
        repo = ""
        advisories = ""
        if data is not None:
            advisories = len(data.get("advisoryKeys", []))
            for project in data.get("relatedProjects", []):
                if project.get("relationType") == "SOURCE_REPO":
                    repo = project["projectKey"]["id"]
                    break
        version_cache[key] = (repo, advisories)
    return version_cache[key]


scorecard_cache = {}


def scorecard(repo):
    """Step 4: get a repo's Scorecard results as {"overall": 7.7, "Code-Review": 10, ...}."""
    if repo == "":
        return {}
    if repo not in scorecard_cache:
        data = get_json(f"{API}/projects/{quote(repo)}")
        scores = {}
        if data is not None and "scorecard" in data:
            scores["overall"] = data["scorecard"].get("overallScore", "")
            for check in data["scorecard"].get("checks", []):
                score = check.get("score", -1)
                # A negative score means the check did not run, so leave it blank
                scores[check["name"]] = score if score >= 0 else ""
        scorecard_cache[repo] = scores
    return scorecard_cache[repo]


def main():
    columns = ["top_package", "package", "version", "relation", "repo",
               "known_advisories", "overall"] + CHECKS
    with open("results.csv", "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(columns)

        for top_package in PACKAGES:
            print("Checking", top_package)
            deps = []
            for version in recent_versions(top_package):
                deps = dependencies(top_package, version)
                if deps:  # found a version deps.dev has analysed
                    print("   using version", version)
                    break
            if not deps:
                print("   no dependency data found, skipping")
                continue

            for dep in deps:
                repo, advisories = repo_and_advisories(dep["name"], dep["version"])
                scores = scorecard(repo)
                row = [top_package, dep["name"], dep["version"], dep["relation"],
                       repo, advisories, scores.get("overall", "")]
                row += [scores.get(check, "") for check in CHECKS]
                writer.writerow(row)

    print("Done. Open results.csv in Excel or Google Sheets.")


main()