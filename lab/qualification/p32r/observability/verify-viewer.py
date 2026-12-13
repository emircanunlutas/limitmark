"""Check the local Grafana viewer role, provisioning and PromQL via loopback."""
import argparse
import base64
import json
from pathlib import Path
import secrets
import urllib.error
import urllib.parse
import urllib.request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("admin_file", type=Path)
    parser.add_argument("--port", type=int, default=13300)
    args = parser.parse_args()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    base = f"http://127.0.0.1:{args.port}"

    def call(path, auth=None, method="GET", data=None, expect=200):
        headers = {}
        if auth:
            headers["Authorization"] = "Basic " + base64.b64encode(":".join(auth).encode()).decode()
        payload = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(data).encode()
        request = urllib.request.Request(base + path, payload, headers, method=method)
        try:
            with opener.open(request, timeout=10) as response:
                code, raw = response.status, response.read()
        except urllib.error.HTTPError as error:
            code, raw = error.code, error.read()
        if code != expect:
            raise RuntimeError(f"{method} {path.split('?')[0]} returned {code}; expected {expect}: {raw[:250].decode()}")
        return json.loads(raw)

    admin = ("admin", args.admin_file.read_text(encoding="utf-8").strip())
    username = "acceptance-" + secrets.token_hex(8)
    viewer = (username, secrets.token_urlsafe(32))
    call("/api/search", expect=401)
    user_id = call("/api/admin/users", admin, "POST", {"login": username, "name": "Local acceptance",
                   "email": username + "@localhost.invalid", "password": viewer[1]})["id"]
    try:
        org = call("/api/user/orgs", viewer)
        if [item["role"] for item in org] != ["Viewer"]:
            raise RuntimeError("viewer role was not enforced")
        uids = {"p32r-health", "p32r-latency", "p32r-resources", "p32r-integrity"}
        dashboards = {item["uid"] for item in call("/api/search", viewer) if item["type"] == "dash-db"}
        if not uids <= dashboards:
            raise RuntimeError("missing provisioned dashboard")
        count = 0
        populated = 0
        for uid in sorted(uids):
            dashboard = call(f"/api/dashboards/uid/{uid}", viewer)["dashboard"]
            if dashboard["editable"]:
                raise RuntimeError("dashboard unexpectedly editable")
            for panel in dashboard["panels"]:
                for target in panel["targets"]:
                    expr = target["expr"].replace("$run", ".+").replace("$data_mode", ".+")
                    query = urllib.parse.urlencode({"query": expr})
                    result = call("/api/datasources/proxy/uid/p32r-prometheus/api/v1/query?" + query, viewer)
                    if result["status"] != "success":
                        raise RuntimeError("PromQL did not evaluate")
                    populated += bool(result["data"]["result"])
                    count += 1
        call("/api/dashboards/db", viewer, "POST", {"dashboard": {"title": "Local acceptance write"}}, expect=403)
        call("/api/datasources", viewer, "POST", {"name": "Local acceptance write"}, expect=403)
        call("/api/datasources/proxy/uid/p32r-prometheus/api/v1/admin/tsdb/snapshot",
             viewer, "POST", expect=403)
        call("/api/snapshots", viewer, "POST", {"dashboard": {"title": "Local acceptance snapshot"}}, expect=403)
        if not populated:
            raise RuntimeError("no dashboard query returned data")
        print(f"Viewer accepted, {len(uids)} dashboards, {count} PromQL queries evaluated ({populated} populated).")
        print("Anonymous access, viewer writes, viewer Prometheus snapshot and viewer Grafana snapshot denied.")
    finally:
        call(f"/api/admin/users/{user_id}", admin, "DELETE")


if __name__ == "__main__":
    main()
