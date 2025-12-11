#!/usr/bin/env python3
"""
react2shell-detection orchestrator

- Authenticates to CrowdStrike Falcon API (cloud-agnostic via FALCON_BASE_URL).
- Queries hosts via an FQL filter.
- Ensures the specified CloudFile exists.
- Opens an RTR session per host and runs the specified detector CloudFile.
- Polls for completion and parses the RESULT line.
- Writes a CSV report.

This script is intentionally straightforward and avoids external dependencies beyond `requests`.
"""

import argparse
import csv
import os
import sys
import time
from typing import Any, Dict, List, Optional

import requests

# =========================
# Configurable defaults
# =========================

DEFAULT_BASE_URL = os.environ.get("FALCON_BASE_URL", "api.crowdstrike.com")
REQUEST_TIMEOUT = 30           # seconds per HTTP call
RTR_POLL_INTERVAL = 5          # seconds between command status checks
RTR_MAX_POLL_SECONDS = 300     # max time to wait for a detector script
RTR_MAX_SESSION_RETRIES = 2    # how many times to retry a failed RTR session


# =========================
# Falcon API client
# =========================

class FalconAPI:
    def __init__(self, client_id: str, client_secret: str, base_url: str) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.token: Optional[str] = None
        self.token_expiry: float = 0.0

    # ----- Low-level helpers -----

    def _auth_headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def authenticate(self) -> None:
        """Obtain or refresh an OAuth2 token."""
        url = f"https://{self.base_url}/oauth2/token"
        resp = self.session.post(
            url,
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
            timeout=REQUEST_TIMEOUT,
        )
        if resp.status_code != 201 and resp.status_code != 200:
            raise RuntimeError(f"OAuth2 token request failed: {resp.status_code} {resp.text}")
        data = resp.json()
        self.token = data.get("access_token")
        expires_in = data.get("expires_in", 1800)
        self.token_expiry = time.time() + expires_in - 60  # refresh 1 min early
        if not self.token:
            raise RuntimeError("No access_token in OAuth2 response")

    def _ensure_token(self) -> None:
        if not self.token or time.time() >= self.token_expiry:
            self.authenticate()

    def _request(self, method: str, path: str, **kwargs) -> Dict[str, Any]:
        self._ensure_token()
        url = f"https://{self.base_url}{path}"
        headers = kwargs.pop("headers", {})
        headers.update(self._auth_headers())
        try:
            resp = self.session.request(
                method,
                url,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
                **kwargs,
            )
        except requests.exceptions.Timeout as e:
            raise RuntimeError(f"HTTP timeout calling {path}: {e}") from e

        # Try one re-auth on 401
        if resp.status_code == 401:
            self.authenticate()
            headers = kwargs.pop("headers", {})
            headers.update(self._auth_headers())
            resp = self.session.request(
                method,
                url,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
                **kwargs,
            )

        try:
            data = resp.json()
        except Exception:
            raise RuntimeError(f"Non-JSON response from {path}: {resp.status_code} {resp.text}")

        return {
            "status_code": resp.status_code,
            "headers": dict(resp.headers),
            "body": data,
        }

    def _get(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self._request("GET", path, params=params or {})

    def _post(self, path: str, json: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self._request("POST", path, json=json or {})

    def _delete(self, path: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self._request("DELETE", path, params=params or {})

    # ----- High-level helpers -----

    def query_devices(self, fql: str, limit: int = 10000) -> List[str]:
        """Scroll query devices and return a list of AIDs."""
        aids: List[str] = []
        params: Dict[str, Any] = {
            "filter": fql,
            "limit": 5000,
        }
        after: Optional[str] = None

        while True:
            if after:
                params["after"] = after
            resp = self._get("/devices/queries/devices-scroll/v1", params=params)
            status = resp["status_code"]
            body = resp["body"]
            if status != 200:
                raise RuntimeError(f"QueryDevicesByFilter failed: {resp}")

            resources = body.get("resources") or []
            aids.extend(resources)

            meta = body.get("meta", {})
            pagination = meta.get("pagination") or {}
            after = pagination.get("after")
            if not after or len(aids) >= limit:
                break

        return aids[:limit]

    def cloudfile_exists(self, name: str) -> bool:
        """Check if an RTR CloudFile with this name exists."""
        resp = self._get("/real-time-response/queries/scripts/v1")
        if resp["status_code"] != 200:
            raise RuntimeError(f"Failed to query CloudFiles: {resp}")
        resources = resp["body"].get("resources") or []
        return name in resources

    def init_rtr_session(self, aid: str) -> Dict[str, Any]:
        """Start an RTR session for a given AID."""
        body = {"device_id": aid}
        return self._post("/real-time-response/entities/sessions/v1", json=body)

    def execute_custom_command(self, session_id: str, base_command: str, command_string: str) -> Dict[str, Any]:
        """Execute an RTR command (e.g., runscript) in an existing session."""
        body = {
            "session_id": session_id,
            "base_command": base_command,
            "command_string": command_string,
        }
        return self._post("/real-time-response/entities/command/v1", json=body)

    def get_command(self, session_id: str, cloud_request_id: str) -> Dict[str, Any]:
        """Poll an RTR command result."""
        return self._get(
            "/real-time-response/entities/command/v1",
            params={"id": session_id, "cloud_request_id": cloud_request_id},
        )

    def delete_session(self, session_id: str, device_id: str) -> Dict[str, Any]:
        """Close an RTR session."""
        return self._delete(
            "/real-time-response/entities/sessions/v1",
            params={"id": session_id, "device_id": device_id},
        )


# =========================
# RESULT / CSV HELPERS
# =========================

def _extract_error(resp: Dict[str, Any]) -> (str, str):
    """Pull first error code/message from a Falcon response body."""
    body = resp.get("body") or {}
    errors = body.get("errors") or []
    if not errors:
        return "", ""
    first = errors[0]
    return str(first.get("code", "")), str(first.get("message", ""))


def parse_result_line(line: str) -> Dict[str, str]:
    """Parse the RESULT line from the detector script into a dict."""
    parts = line.strip().split("|")
    if not parts or parts[0] != "RESULT":
        raise ValueError("Line does not start with RESULT")
    result: Dict[str, str] = {}
    for kv in parts[1:]:
        if "=" not in kv:
            continue
        k, v = kv.split("=", 1)
        result[k] = v
    return result


# =========================
# Host scanning logic
# =========================

def scan_host(api: FalconAPI, aid: str, cloud_file: str) -> Dict[str, Any]:
    """
    Execute the detector CloudFile on a single host and return a row dict
    suitable for CSV writing.
    """
    row: Dict[str, Any] = {
        "aid": aid,
        "hostname": "",
        "status": "error",
        "error_code": "",
        "error_message": "",
        "vuln_nextjs": "",
        "vuln_rsc": "",
        "nextjs_paths": "",
        "rsc_paths": "",
    }

    session_id: Optional[str] = None
    retries = 0

    try:
        while retries <= RTR_MAX_SESSION_RETRIES:
            retries += 1
            # Start RTR session
            sess_resp = api.init_rtr_session(aid)
            if sess_resp["status_code"] != 201 and sess_resp["status_code"] != 200:
                code, msg = _extract_error(sess_resp)
                row["error_code"] = code or str(sess_resp["status_code"])
                row["error_message"] = msg or "init_rtr_session failed"
                # If sensor comms cannot be established, no point in retrying
                if code == "40401":
                    return row
                if retries > RTR_MAX_SESSION_RETRIES:
                    return row
                time.sleep(3)
                continue

            body = sess_resp["body"]
            resources = body.get("resources") or []
            if not resources:
                row["error_message"] = "No RTR resources in init response"
                return row
            session_id = resources[0].get("session_id")
            if not session_id:
                row["error_message"] = "No session_id in RTR init response"
                return row

            # Build and execute the runscript command
            command_string = f'runscript -CloudFile="{cloud_file}"'
            cmd_resp = api.execute_custom_command(
                session_id=session_id,
                base_command="runscript",
                command_string=command_string,
            )
            if cmd_resp["status_code"] != 201 and cmd_resp["status_code"] != 200:
                code, msg = _extract_error(cmd_resp)
                row["error_code"] = code or str(cmd_resp["status_code"])
                row["error_message"] = msg or "execute_custom_command failed"
                if retries > RTR_MAX_SESSION_RETRIES:
                    return row
                time.sleep(3)
                continue

            cmd_body = cmd_resp["body"]
            cmd_resources = cmd_body.get("resources") or []
            if not cmd_resources:
                row["error_message"] = "No command resources in execute response"
                return row
            cloud_request_id = cmd_resources[0].get("cloud_request_id")
            if not cloud_request_id:
                row["error_message"] = "No cloud_request_id in execute response"
                return row

            # Poll for result
            deadline = time.time() + RTR_MAX_POLL_SECONDS
            last_stdout = ""
            while time.time() < deadline:
                get_resp = api.get_command(session_id=session_id, cloud_request_id=cloud_request_id)
                if get_resp["status_code"] != 200:
                    code, msg = _extract_error(get_resp)
                    row["error_code"] = code or str(get_resp["status_code"])
                    row["error_message"] = msg or "get_command failed"
                    break

                get_body = get_resp["body"]
                get_resources = get_body.get("resources") or []
                if not get_resources:
                    time.sleep(RTR_POLL_INTERVAL)
                    continue

                cmd_resource = get_resources[0]
                state = cmd_resource.get("state", "").lower()
                last_stdout = cmd_resource.get("stdout", "") or ""

                if state in ("complete", "succeeded", "success"):
                    # Parse stdout for RESULT line
                    lines = [ln for ln in last_stdout.splitlines() if ln.strip()]
                    result_line = None
                    for ln in lines:
                        if ln.startswith("RESULT|"):
                            result_line = ln
                            break

                    if not result_line:
                        row["error_message"] = "No RESULT line found in script output"
                        break

                    parsed = parse_result_line(result_line)
                    row["hostname"] = parsed.get("hostname", "")
                    row["status"] = "ok"
                    row["vuln_nextjs"] = parsed.get("vuln_nextjs", "")
                    row["vuln_rsc"] = parsed.get("vuln_rsc", "")
                    row["nextjs_paths"] = parsed.get("nextjs_paths", "")
                    row["rsc_paths"] = parsed.get("rsc_paths", "")
                    row["error_code"] = ""
                    row["error_message"] = ""
                    return row

                if state in ("failed", "error"):
                    row["error_message"] = f"RTR command state={state}"
                    break

                time.sleep(RTR_POLL_INTERVAL)

            # If we got here, we hit timeout or error – retry once more if allowed
            if retries > RTR_MAX_SESSION_RETRIES:
                if not row["error_message"]:
                    row["error_message"] = "Timed out waiting for detector script"
                return row

        return row
    finally:
        if session_id:
            try:
                api.delete_session(session_id=session_id, device_id=aid)
            except Exception:
                pass


# =========================
# CLI
# =========================

def main() -> None:
    parser = argparse.ArgumentParser(description="React2Shell Next.js / React RSC fleet scanner (Falcon RTR).")
    parser.add_argument(
        "--filter",
        required=True,
        help="FQL filter for hosts (e.g. 'platform_name:\"Linux\"+tags:\"prod\"')",
    )
    parser.add_argument(
        "--cloud-file",
        required=True,
        help="Name of the RTR CloudFile to execute (e.g. react2shell-detect-linux).",
    )
    parser.add_argument(
        "--out",
        default="react2shell-results.csv",
        help="Output CSV file path.",
    )
    args = parser.parse_args()

    client_id = os.environ.get("FALCON_CLIENT_ID")
    client_secret = os.environ.get("FALCON_CLIENT_SECRET")
    base_url = os.environ.get("FALCON_BASE_URL", DEFAULT_BASE_URL)

    if not client_id or not client_secret:
        print("FALCON_CLIENT_ID and FALCON_CLIENT_SECRET must be set in the environment.", file=sys.stderr)
        sys.exit(1)

    api = FalconAPI(client_id=client_id, client_secret=client_secret, base_url=base_url)

    print(f"[+] Querying hosts with filter: {args.filter}")
    aids = api.query_devices(args.filter)
    print(f"[+] Found {len(aids)} host(s) matching filter.")

    if not aids:
        print("[!] No hosts to scan. Exiting.")
        return

    # Optional CloudFile existence check (can be skipped if desired)
    try:
        if not api.cloudfile_exists(args.cloud_file):
            print(f"[!] CloudFile '{args.cloud_file}' not found in Falcon. Please upload it first.", file=sys.stderr)
            sys.exit(1)
    except Exception as e:
        print(f"[!] Warning: failed to verify CloudFile existence: {e}", file=sys.stderr)

    fieldnames = [
        "aid",
        "hostname",
        "status",
        "error_code",
        "error_message",
        "vuln_nextjs",
        "vuln_rsc",
        "nextjs_paths",
        "rsc_paths",
    ]

    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()

        for idx, aid in enumerate(aids, 1):
            print(f"[+] ({idx}/{len(aids)}) Scanning host AID={aid} ...")
            try:
                row = scan_host(api, aid, cloud_file=args.cloud_file)
            except Exception as e:
                row = {
                    "aid": aid,
                    "hostname": "",
                    "status": "error",
                    "error_code": "",
                    "error_message": f"Unhandled exception: {e}",
                    "vuln_nextjs": "",
                    "vuln_rsc": "",
                    "nextjs_paths": "",
                    "rsc_paths": "",
                }
            writer.writerow(row)

    print(f"[+] Scan complete. Results written to: {args.out}")


if __name__ == "__main__":
    main()
