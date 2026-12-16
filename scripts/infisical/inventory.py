"""Read-only, operator-side inventory for ADR 0064. Never request secret values."""
import argparse
import collections
import datetime
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
import uuid

HOST = "app.infisical.com"
MAX_REPLY = 8 * 1024 * 1024
REPORT_VERSION = 2
WORKER_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
CLOUDFLARE_ACCOUNT = re.compile(r"[a-f0-9]{32}")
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
    return get_metadata(token, resource + "?projectId=" + identifier(project))


def worker_connection(token, connection_id):
    return get_metadata(token, "v1/app-connections/cloudflare/" + identifier(connection_id))


def get_metadata(token, resource):
    connection = http.client.HTTPSConnection(HOST, timeout=20)
    try:
        # Pinned origin, no redirects, inherited proxy or caller-provided URL.
        connection.request("GET", "/api/" + resource,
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


def scope_hold(provider, target):
    """Apply the same boundary when reading a snapshot as when taking one."""
    if provider not in SCOPE:
        return "unsupported-destination"
    if target.keys() - set(SCOPE[provider]):
        return "unknown-destination-fields"
    if provider == "github" and (target.get("scope"), target.get("secretType")) != ("repository", "actions"):
        return "check-github-scope"
    if provider == "vercel" and (target.get("scope"), target.get("env")) != ("project", "production"):
        return "vercel-scope-unconfirmed"
    if provider == "railway" and target.get("environmentName", "").casefold() not in ("prod", "production"):
        return "check-railway-environment"
    if provider == "cloudflare-workers" and not WORKER_NAME.fullmatch(target.get("scriptId", "")):
        return "check-worker-scope"
    return None


def delivery(project, item):
    row = base(project, item, "isAutoSyncEnabled")
    holds = row["holds"]
    provider = label(item["destination"])
    cfg = item["destinationConfig"]
    require(isinstance(cfg, dict))
    scope = {}
    for key in SCOPE.get(provider, ()):
        val = cfg.get(key)
        if val is None or val == "":
            holds.append("missing-" + key)
        else:
            scope[key] = label(val)
    extra = cfg.keys() - set(SCOPE.get(provider, ()))
    if provider == "vercel" and "sensitive" in extra:
        row["sensitive"] = flag(cfg["sensitive"])
        extra.remove("sensitive")
    if extra and provider in SCOPE:
        holds.append("unknown-destination-fields")
    reason = scope_hold(provider, scope)
    if reason:
        holds.append(reason)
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
    result = {"version": REPORT_VERSION, "organizationId": orgs.pop(), "projects": [], "deliveries": [],
              "rotations": [], "manualReview": ["runtime-consumers", "CI-identities",
              "service-overrides", "key-parity", "destination-permissions", "rollback"]}
    seen = set()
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
    shared = shared_northflank_routes(result["deliveries"])
    for route in result["deliveries"]:
        if route["id"] in shared:
            route["holds"].append("shared-northflank-project")
    for key in ["deliveries", "rotations"]:
        result[key].sort(key=lambda r: (r["source"]["project"], r["name"], r["id"]))
    return result


NF_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}")
NF_UID = re.compile(r"[a-f0-9]{24}")


def shared_northflank_routes(routes):
    """Even paused staging in a production project requires a separate review."""
    projects = collections.defaultdict(list)
    for row in routes:
        if row["destination"] == "northflank" and "projectId" in row["target"]:
            projects[label(row["target"]["projectId"]).casefold()].append(row)
    return {r["id"] for group in projects.values()
            if len({identifier(r["source"]["environmentId"]) for r in group}) > 1
            for r in group}


def northflank_list(kind, project):
    """Use only the CLI's metadata lists. A single group lookup would return values."""
    require((kind == "projects" and project is None)
            or (kind in ("services", "jobs", "secrets") and NF_ID.fullmatch(project)))
    exe = shutil.which("northflank")
    require(exe and os.path.isabs(exe))
    args = [exe, "list", kind, "--noDefaults", "--quiet", "--loadAll", "--output", "json"]
    if project is not None:
        args += ["--projectId", project]
    with tempfile.TemporaryDirectory() as work:
        result = subprocess.run(args, cwd=work, timeout=45, check=True,
                                env={k: os.environ[k] for k in ("HOME", "PATH", "TMPDIR") if k in os.environ},
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return read_json(result.stdout)


def northflank_index(listing, kind, project=None):
    # --loadAll returns just the requested collection. Reject residual pagination.
    reply = listing(kind, project)
    require(set(reply) == {kind} and isinstance(reply[kind], list))
    found = {}
    uids = set()
    for row in reply[kind]:
        key = row["id"]
        require(NF_ID.fullmatch(key) and key not in found)
        if project is not None:
            require(row["projectId"] == project)
        if kind != "secrets":
            require(NF_UID.fullmatch(row["uid"]) and row["uid"] not in uids)
            uids.add(row["uid"])
        found[key] = row
    return found


def northflank_members(group, resources):
    rules = group["restrictions"]
    restricted = flag(rules["restricted"])
    require(isinstance(rules["tags"], list) and isinstance(rules["stageIds"], list)
            and isinstance(rules.get("nfObjects", []), list))
    if (rules.keys() - {"restricted", "nfObjects", "tags", "tagMatchCondition", "stageIds"}
            or rules["tags"] or rules["stageIds"] or rules.get("tagMatchCondition", "or") not in ("and", "or")):
        return None
    members = set()
    for obj in rules.get("nfObjects", []):
        if set(obj) != {"type", "id"}:
            return None
        ref = obj["type"], obj["id"]
        if ref not in resources or ref in members:
            return None
        members.add(ref)
    return members if restricted else set(resources)


def northflank_groups(listing, project, uid):
    resources = {(kind, key): obj["uid"] for kind in ("service", "job")
                 for key, obj in northflank_index(listing, kind + "s", project).items()}
    groups = northflank_index(listing, "secrets", project)
    access = collections.defaultdict(set)
    for key, group in groups.items():
        require(type(group["priority"]) is int and 0 <= group["priority"] <= 100)
        members = northflank_members(group, resources)
        # An unresolved selector even on an unrelated group could hide overlap.
        if members is None:
            return None
        for ref in members:
            access[ref].add(key)
    return {key: dict(projectUid=uid, projectId=project, secretGroupId=key,
                      restricted=group["restrictions"]["restricted"],
                      scope=group["secretType"], priority=group["priority"],
                      consumers=[dict(type=ref[0], id=ref[1], uid=resources[ref],
                                      otherGroups=sorted(keys - {key}))
                                 for ref, keys in sorted(access.items()) if key in keys])
            for key, group in groups.items() if group["type"] == "secret"
            and group["secretType"] in ("environment", "arguments", "environment-arguments")}


def check_northflank(report, pins, listing):
    """Add evidence and holds. A matching project never clears a prior hold."""
    require(pins and len(pins) == len(set(pins)) and all(NF_UID.fullmatch(pin) for pin in pins))

    def selected():
        projects = northflank_index(listing, "projects")
        result = {key: row["uid"] for key, row in projects.items()
                  if row["uid"] in pins and row["lifecycleStatus"] == "created"}
        require(len(result) == len(pins))
        return result

    projects = selected()
    routes = [r for r in report["deliveries"] if r["destination"] == "northflank"]
    require(projects.keys() <= {r["target"].get("projectId") for r in routes})
    checked = {key: northflank_groups(listing, key, uid) for key, uid in projects.items()}
    require(projects == selected())
    for route in routes:
        require("northflankCheck" not in route)
        project = route["target"].get("projectId")
        key = route["target"].get("secretGroupId")
        if project not in checked or "unknown-destination-fields" in route["holds"]:
            route["holds"].append("northflank-project-unconfirmed")
        elif checked[project] is None:
            route["holds"].append("northflank-access-unresolved")
        elif key not in checked[project]:
            route["holds"].append("northflank-group-unconfirmed")
        else:
            route["northflankCheck"] = checked[project][key]
            if not route["northflankCheck"]["consumers"]:
                route["holds"].append("northflank-no-consumers")


def vercel_projects(team, ids):
    """Only project metadata, with an explicit Vercel account and no local link."""
    exe = shutil.which("vercel")
    require(exe and os.path.isabs(exe))
    with tempfile.TemporaryDirectory() as work:
        reply = subprocess.run(
            [exe, "api", "/v10/projects?limit=100&ids=" + ",".join(ids),
             "--scope", team, "--non-interactive", "--raw", "--method", "GET"],
            cwd=work, env=dict(os.environ, VERCEL_TELEMETRY_DISABLED="1"),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=45, check=True)
        return read_json(reply.stdout)


def check_vercel(report, team, get):
    """Add holds only. Names and previous successful deliveries are not identities."""
    require(re.fullmatch(r"team_[a-zA-Z0-9]{1,64}", team))
    by_id = collections.defaultdict(list)
    for route in report["deliveries"]:
        if route["destination"] != "vercel":
            continue
        target = route["target"]
        if "unknown-destination-fields" in route["holds"] or "vercel-scope-unconfirmed" in route["holds"]:
            continue
        if (target.get("teamId") != team or not target.get("appName")
                or not re.fullmatch(r"prj_[a-zA-Z0-9]{1,64}", target.get("app", ""))):
            route["holds"].append("vercel-scope-unconfirmed")
            continue
        by_id[target["app"]].append(route)
    require(by_id)
    ids = sorted(by_id)
    for start in range(0, len(ids), 100):
        batch = ids[start:start + 100]
        reply = get(team, batch)
        require(isinstance(reply, dict) and isinstance(reply.get("pagination"), dict))
        projects = rows(reply, "projects")
        page = reply["pagination"]
        require(type(page.get("count")) is int and page["count"] == len(projects)
                and "next" in page and page["next"] is None)
        found = {}
        for project in projects:
            pid = project["id"]
            require(pid in batch and pid not in found and project["accountId"] == team)
            found[pid] = label(project["name"])
        for pid in batch:
            for route in by_id[pid]:
                if pid not in found:
                    route["holds"].append("vercel-project-unconfirmed")
                elif route["target"]["appName"] != found[pid]:
                    route["holds"].append("vercel-project-renamed")


def worker_deployments(account, script):
    """Use the operator's Wrangler login in an empty directory, never an inherited API token."""
    require(CLOUDFLARE_ACCOUNT.fullmatch(account) and WORKER_NAME.fullmatch(script))
    exe = shutil.which("wrangler")
    require(exe and os.path.isabs(exe))
    with tempfile.TemporaryDirectory() as work:
        env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR") if key in os.environ}
        env.update(CI="true", WRANGLER_SEND_METRICS="false", WRANGLER_LOG_PATH=work,
                   CLOUDFLARE_ACCOUNT_ID=account)
        result = subprocess.run([exe, "deployments", "list", "--name", script, "--json"],
                                cwd=work, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=45, check=True)
        return read_json(result.stdout)


def latest_worker_deployment(reply):
    require(isinstance(reply, list))
    by_time = {}
    seen = set()
    for row in reply:
        key = identifier(row["id"])
        stamp = datetime.datetime.fromisoformat(label(row["created_on"]).replace("Z", "+00:00"))
        require(stamp.tzinfo is not None and stamp not in by_time and key not in seen)
        seen.add(key)
        by_time[stamp] = key, row["versions"]
    if not by_time:
        return None
    key, versions = by_time[max(by_time)]
    require(isinstance(versions, list))
    if len(versions) != 1 or versions[0]["percentage"] != 100:
        return None
    return key, identifier(versions[0]["version_id"])


def worker_confirmed(route):
    """Old reports and a cleared hold alone cannot enable a Worker rehearsal."""
    record = route.get("workerCheck")
    try:
        return (isinstance(record, dict)
                and bool(CLOUDFLARE_ACCOUNT.fullmatch(record["accountId"]))
                and record["scriptId"] == route["target"]["scriptId"]
                and bool(WORKER_NAME.fullmatch(record["scriptId"]))
                and identifier(record["connectionId"]) == identifier(route["connectionId"])
                and identifier(record["deploymentId"]) == record["deploymentId"]
                and identifier(record["versionId"]) == record["versionId"])
    except (KeyError, ValueError, TypeError):
        return False


def check_workers(report, account, lookup, deployments):
    """Confirm the sync's own connection and a deployment in the specified account."""
    require(CLOUDFLARE_ACCOUNT.fullmatch(account))
    routes = [r for r in report["deliveries"] if r["destination"] == "cloudflare-workers"]
    require(routes)
    connections = {}
    for route in routes:
        holds = route["holds"]
        require("confirm-worker-account" in holds and "workerCheck" not in route)
        script = route["target"].get("scriptId", "")
        if "check-worker-scope" in holds or "unknown-destination-fields" in holds:
            continue
        require(WORKER_NAME.fullmatch(script))
        cid = identifier(route["connectionId"])
        if cid not in connections:
            meta = lookup(cid)["appConnection"]
            require(identifier(meta["id"]) == cid and identifier(meta["orgId"]) == report["organizationId"]
                    and meta["app"] == "cloudflare" and meta["method"] == "api-token"
                    and set(meta["credentials"]) == {"accountId"})
            connections[cid] = meta["projectId"], label(meta["credentials"]["accountId"])
        project, owner = connections[cid]
        require(project is None or identifier(project) == route["source"]["projectId"])
        if owner != account:
            continue
        active = latest_worker_deployment(deployments(account, script))
        if active is None:
            continue
        route["workerCheck"] = dict(accountId=account, scriptId=script, connectionId=cid,
                                    deploymentId=active[0], versionId=active[1])
        holds.remove("confirm-worker-account")


def discover(org, cloudflare_account=None):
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
        report = inventory(projects, lambda resource, pid: fetch(token, resource, pid))
        if cloudflare_account is not None:
            check_workers(report, cloudflare_account, lambda cid: worker_connection(token, cid),
                          worker_deployments)
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--org", required=True, help="Infisical Cloud organization name or ID")
    parser.add_argument("--out", required=True, help="New local report path (private metadata)")
    parser.add_argument("--vercel-team", help="Also check production project IDs against this Vercel team ID")
    parser.add_argument("--cloudflare-account", help="Confirm Worker deployments in this Cloudflare account ID")
    parser.add_argument("--northflank-project", action="append", metavar="UID",
                        help="Check secret groups and possible consumers in this Northflank project (repeatable)")
    args = parser.parse_args()
    try:
        report = discover(args.org, args.cloudflare_account)
        if args.vercel_team is not None:
            check_vercel(report, args.vercel_team, vercel_projects)
        if args.northflank_project:
            check_northflank(report, args.northflank_project, northflank_list)
        data = json.dumps(report, indent=2, ensure_ascii=True) + "\n"
        with open(args.out, "x", opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
            file.write(data)
        if args.vercel_team is not None:
            routes = [r for r in report["deliveries"] if r["destination"] == "vercel"]
            print(f"Vercel: {sum(bool(r['holds']) for r in routes)} of {len(routes)} routes have holds.")
        if args.cloudflare_account is not None:
            workers = [r for r in report["deliveries"] if r["destination"] == "cloudflare-workers"]
            print(f"Cloudflare: {sum(map(worker_confirmed, workers))} of {len(workers)} Workers confirmed.")
        if args.northflank_project:
            routes = [r for r in report["deliveries"] if r["destination"] == "northflank"]
            print(f"Northflank: {sum(bool(r['holds']) for r in routes)} of {len(routes)} routes have holds.")
        print(f"{len(report['projects'])} projects, {len(report['deliveries'])} syncs, "
              f"{len(report['rotations'])} rotations. Review only. No changes applied.")
    except FileExistsError:
        sys.exit("The report already exists. Choose a new file.")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError,
            http.client.HTTPException, RecursionError, OverflowError):
        sys.exit("Inventory failed. Check the CLI sessions, organization, scopes and output path.")


if __name__ == "__main__":
    main()
