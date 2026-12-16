"""Read-only, operator-side inventory for ADR 0064. Never request secret values."""
import argparse
import collections
import datetime
import http.client
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unicodedata
import uuid

HOST = "app.infisical.com"
MAX_REPLY = 8 * 1024 * 1024
# These fields identify the destination on a review screen. Never serialize
# arbitrary provider configuration, descriptions, job output or error messages.
SCOPE = {
    "northflank": ("projectId", "secretGroupId"),
    "railway": ("projectId", "environmentId", "projectName", "environmentName"),
    "vercel": ("teamId", "app", "appName", "env", "scope"),
    "github": ("owner", "repo", "scope", "secretType"),
    "cloudflare-workers": ("scriptId",),
}


def require(condition):
    if not condition:
        raise ValueError("Incomplete inventory")


def label(s):
    require(isinstance(s, str) and 0 < len(s) <= 512 and s == s.strip())
    require(all(unicodedata.category(c)[0] != "C" for c in s))
    return s


def identifier(s):
    return str(uuid.UUID(label(s)))


def unique_pairs(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs))
    return data


def read_json(data):
    require(len(data) <= MAX_REPLY)
    return json.loads(data, object_pairs_hook=unique_pairs)


def flag(value):
    require(isinstance(value, bool))
    return value


def fetch(token, resource, project):
    connection = http.client.HTTPSConnection(HOST, timeout=20)
    try:
        # Pinned origin, no redirects, inherited proxy or caller-provided URL.
        connection.request("GET", "/api/" + resource + "?projectId=" + identifier(project),
                           headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
        response = connection.getresponse()
        require(response.status == 200)
        return read_json(response.read(MAX_REPLY + 1))
    finally:
        connection.close()


def rows(data, field):
    require(isinstance(data[field], list))
    require(not data.get("nextCursor") and not data.get("hasMore"))
    require(data.get("totalCount", len(data[field])) == len(data[field]))
    return data[field]


def source(project, item):
    env = item["environment"]
    folder = item["folder"]
    require(item["projectId"] == project["id"] and folder["id"] == item["folderId"])
    require(any(e["id"] == env["id"] and e["slug"] == env["slug"] for e in project["environments"]))
    path = label(folder["path"])
    require(path == "/" or (path.startswith("/") and not any(
        part in ("", ".", "..") for part in path[1:].split("/"))))
    return {"project": label(project["name"]), "projectId": identifier(project["id"]),
            "environment": label(env["slug"]), "environmentId": identifier(env["id"]),
            "path": path, "folderId": identifier(folder["id"])}


def base(project, item, enabled):
    return {"id": identifier(item["id"]), "name": label(item["name"]),
            "source": source(project, item), "connectionId": identifier(item["connectionId"]),
            "automatic": flag(item[enabled]), "holds": [] if item[enabled] else ["paused"]}


def delivery(project, item):
    row = base(project, item, "isAutoSyncEnabled")
    holds = row["holds"]
    provider = label(item["destination"])
    cfg = item["destinationConfig"]
    scope = {}
    for key in SCOPE.get(provider, ()):
        val = cfg.get(key)
        if val is None or val == "":
            holds.append("missing-" + key)
        else:
            scope[key] = label(val)
    if provider not in SCOPE:
        holds.append("unsupported-destination")
    if provider == "github" and (scope.get("scope"), scope.get("secretType")) != ("repository", "actions"):
        holds.append("check-github-scope")
    if provider == "cloudflare-workers":
        holds.append("confirm-worker-account")
    if item["syncStatus"] != "succeeded":
        holds.append("last-delivery-unconfirmed")
    opts = item["syncOptions"]
    if opts.get("disableSecretDeletion") is not True:
        holds.append("review-deletion")
    if item.get("includeAllSubFolders") or opts.get("includeAllSubFolders"):
        holds.append("review-subfolders")
    if row["source"]["environment"].casefold() not in ("prod", "production"):
        holds.append("verify-nonproduction-isolation")
    row.update(destination=provider, target=scope)
    return row


def rotation(project, item):
    row = base(project, item, "isAutoRotationEnabled")
    kind = label(item["type"])
    if kind not in ("cloudflare-r2-access-key", "open-router-api-key"):
        row["holds"].append("unsupported-rotation")
    if item["rotationStatus"] != "success":
        row["holds"].append("last-rotation-unconfirmed")
    due = item.get("nextRotationAt")
    if due:
        dt = datetime.datetime.fromisoformat(label(due).replace("Z", "+00:00"))
        require(dt.tzinfo is not None)
        due = dt.astimezone(datetime.timezone.utc).isoformat()
    else:
        row["holds"].append("check-schedule")
    row.update(kind=kind, nextRotationAt=due)
    return row


def inventory(projects, get):
    require(isinstance(projects, list) and projects)
    orgs = {identifier(p["orgId"]) for p in projects}
    require(len(orgs) == 1)
    result = {"version": 1, "organizationId": orgs.pop(), "projects": [], "deliveries": [],
              "rotations": [], "manualReview": ["runtime-consumers", "CI-identities",
              "service-overrides", "key-parity", "destination-permissions", "rollback"]}
    seen = set()
    nf = collections.defaultdict(list)
    for project in sorted(projects, key=lambda p: p["id"]):
        pid = identifier(project["id"])
        require(pid not in seen)
        seen.add(pid)
        result["projects"].append({"name": label(project["name"]), "id": pid,
            "environments": sorted(label(e["slug"]) for e in project["environments"])})
        for resource, field, parse, key in [
            ("v1/secret-syncs", "secretSyncs", delivery, "deliveries"),
            ("v2/secret-rotations", "secretRotations", rotation, "rotations"),
        ]:
            for raw in rows(get(resource, pid), field):
                row = parse(project, raw)
                require(row["id"] not in seen)
                seen.add(row["id"])
                result[key].append(row)
                if row.get("destination") == "northflank" and "projectId" in row["target"]:
                    nf[row["target"]["projectId"]].append(row)
    # A staging group in a production project still crosses the project boundary.
    for group in nf.values():
        if len({r["source"]["environmentId"] for r in group}) > 1:
            for r in group:
                r["holds"].append("shared-northflank-project")
    for key in ["deliveries", "rotations"]:
        result[key].sort(key=lambda r: (r["source"]["project"], r["name"], r["id"]))
    return result


def discover(org):
    exe = shutil.which("infisical")
    require(exe and os.path.isabs(exe))
    with tempfile.TemporaryDirectory() as work:
        def cli(*args):
            # Ignore a repository's domain override and local config.
            return subprocess.run([exe, *args, "--domain", "https://" + HOST + "/api",
                                   "--org", label(org), "--telemetry=false"],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, timeout=45, check=True, cwd=work).stdout
        projects = read_json(cli("sm", "projects", "list", "-o", "json"))
        token = cli("user", "get", "token", "--plain").decode("ascii").strip()
        require(token and not any(c.isspace() for c in token))
        return inventory(projects, lambda resource, pid: fetch(token, resource, pid))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--org", required=True, help="Infisical Cloud organization name or ID")
    parser.add_argument("--out", required=True, help="New local report path (private metadata)")
    args = parser.parse_args()
    try:
        report = discover(args.org)
        data = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
        with open(args.out, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
            file.write(data)
        print(f"{len(report['projects'])} projects, {len(report['deliveries'])} syncs, "
              f"{len(report['rotations'])} rotations. Review only. No changes applied.")
    except FileExistsError:
        sys.exit("The report already exists. Choose a new file.")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError,
            http.client.HTTPException, RecursionError, OverflowError):
        sys.exit("Inventory failed. Check the Infisical CLI session, organization, scopes and output path.")


if __name__ == "__main__":
    main()
