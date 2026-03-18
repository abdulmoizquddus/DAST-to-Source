import requests
import urllib3
import json

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BLACK_DUCK_URL = "https://cvms-dev-content.appsectools.dps.kone.com"
API_TOKEN = "secret-token:t7PrBXyF5AYdfCJw8IjmdtrtMWTyFK37N8VAXGoI"

# ── Approach 1: API Key against the real dashboard endpoints ──────────────────
api_headers = {
    "API-Key": API_TOKEN,
    "Accept": "*/*",
}

print("=== APPROACH 1: API Key on dashboard endpoints ===")
r = requests.get(f"{BLACK_DUCK_URL}/srm/projects/all", headers=api_headers, verify=False)
print(f"  /srm/projects/all → {r.status_code}")
if r.status_code == 200:
    print(f"  ✅ Preview: {r.text[:300]}")

# ── Approach 2: Session cookie (paste your fresh JSESSIONID below) ────────────
# Copy the latest JSESSIONID from your browser DevTools → Application → Cookies
JSESSIONID = "<paste-your-fresh-JSESSIONID-here>"

cookie_headers = {
    "Accept": "*/*",
    "Referer": f"{BLACK_DUCK_URL}/srm/projects/all",
}
cookies = {"JSESSIONID": JSESSIONID}

print("\n=== APPROACH 2: JSESSIONID Cookie ===")

# Get projects
projects_r = requests.get(
    f"{BLACK_DUCK_URL}/srm/projects/all",
    headers=cookie_headers,
    cookies=cookies,
    verify=False
)
print(f"  /srm/projects/all → {projects_r.status_code}")

if projects_r.status_code == 200:
    projects = projects_r.json()
    print(f"  ✅ Total projects: {len(projects)}")

    # Use first project to find findings endpoint
    project_id = projects[0].get("id")
    project_name = projects[0].get("name")
    print(f"\n  Testing findings for: {project_name} (id={project_id})")

    # Try findings endpoints using the real /srm/ (not /srm/x/) base
    finding_candidates = [
        f"/srm/projects/{project_id}/findings",
        f"/srm/projects/{project_id}/vulnerabilities",
        f"/srm/projects/{project_id}/issues",
        f"/srm/findings?projectId={project_id}",
        f"/srm/triage/{project_id}",
        f"/srm/triage-store/{project_id}",
        f"/srm/api/projects/{project_id}/findings",
    ]

    for url in finding_candidates:
        resp = requests.get(
            f"{BLACK_DUCK_URL}{url}",
            headers=cookie_headers,
            cookies=cookies,
            verify=False
        )
        print(f"    {resp.status_code} → {url}")
        if resp.status_code == 200:
            print(f"      ✅ SUCCESS! Preview: {resp.text[:300]}\n")