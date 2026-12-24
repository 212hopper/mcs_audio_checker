import requests
import json
import urllib3
import os
import sys
import base64
import time
import pyodbc
from datetime import datetime, timedelta, timezone


def load_env_file(path=".env"):
    """Load KEY=value pairs from .env if present. Container env vars take precedence."""
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and key not in os.environ:
                os.environ[key] = value


load_env_file()

# === CONFIG - READ FROM ENVIRONMENT VARIABLES ===
mcs_ip_primary = os.getenv('MCS_IP_PRIMARY')
mcs_ip_secondary = os.getenv('MCS_IP_SECONDARY')
access_port = os.getenv('MCS_PORT', '443')

if not mcs_ip_primary or not mcs_ip_secondary:
    raise Exception("MCS_IP_PRIMARY and MCS_IP_SECONDARY environment variables are required")

base_primary = f"https://{mcs_ip_primary}:{access_port}"
base_secondary = f"https://{mcs_ip_secondary}:{access_port}"

username = os.getenv('MCS_USERNAME')
password = os.getenv('MCS_PASSWORD')

if not username or not password:
    raise Exception("MCS_USERNAME and MCS_PASSWORD environment variables are required")

# === SQL SERVER CONFIG (TAG user database; never master, never sa) ===
FORBIDDEN_SQL_DATABASES = frozenset({"master", "model", "msdb", "tempdb"})


def normalize_sql_server(server):
    """ODBC/SQL Server uses a comma before the port (host,port), not a colon."""
    if not server:
        return server
    server = server.strip()
    if server.count(":") == 1:
        host, port = server.rsplit(":", 1)
        if port.isdigit():
            rewritten = f"{host},{port}"
            print(f"WARNING: SQL_SERVER used colon before port; rewriting to {rewritten}")
            return rewritten
    return server


SQL_SERVER = normalize_sql_server(os.getenv('SQL_SERVER'))
SQL_DATABASE = (os.getenv('SQL_DATABASE') or '').strip()
SQL_USERNAME = (os.getenv('SQL_USERNAME') or '').strip()
SQL_PASSWORD = os.getenv('SQL_PASSWORD')

if not SQL_SERVER or not SQL_DATABASE or not SQL_USERNAME or not SQL_PASSWORD:
    raise Exception(
        "SQL_SERVER, SQL_DATABASE, SQL_USERNAME, and SQL_PASSWORD environment variables are required"
    )

if SQL_DATABASE.lower() in FORBIDDEN_SQL_DATABASES:
    raise Exception(
        f"SQL_DATABASE={SQL_DATABASE!r} is a system database. Use TAG (a user database), not master."
    )

if SQL_USERNAME.lower() == "sa":
    raise Exception("SQL_USERNAME must not be sa. Use tag_sql (db_owner of TAG only).")

# === TEAMS WEBHOOK CONFIG ===
TEAMS_WEBHOOK_URL = (os.getenv('TEAMS_WEBHOOK_URL') or '').strip().strip('"').strip("'")

# === POLL INTERVAL CONFIG ===
POLL_INTERVAL = int(os.getenv('POLL_INTERVAL', '600'))  # Default 600 seconds (10 minutes)
print(f"Poll interval set to: {POLL_INTERVAL} seconds ({POLL_INTERVAL/60} minutes)")

# === PTS INTERVAL CHECK CONFIG ===
PTS_INTERVAL_THRESHOLD = float(os.getenv('PTS_INTERVAL_THRESHOLD', '2000'))
PTS_PCR_GAP_THRESHOLD = float(os.getenv('PTS_PCR_GAP_THRESHOLD', '4000'))
print(f"PTS interval threshold: {PTS_INTERVAL_THRESHOLD}")
print(f"PTS-PCR gap threshold: {PTS_PCR_GAP_THRESHOLD}")

# === HEARTBEAT CONFIG ===
HEARTBEAT_URL = (os.getenv('HEARTBEAT_URL') or '').strip()
HEARTBEAT_API_KEY = (os.getenv('HEARTBEAT_API_KEY') or '').strip()
HEARTBEAT_NAME = (os.getenv('HEARTBEAT_NAME') or 'MCS - LATM Audio Checker').strip()

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# === Pure-Python JWT exp extractor ===
def get_jwt_exp(token):
    try:
        payload = token.split('.')[1]
        payload += '=' * (-len(payload) % 4)
        decoded = base64.b64decode(payload)
        return json.loads(decoded).get("exp", 0)
    except:
        return 0


def build_connection_string():
    return (
        "Driver={ODBC Driver 18 for SQL Server};"
        f"Server={SQL_SERVER};"
        f"Database={SQL_DATABASE};"
        f"UID={SQL_USERNAME};"
        f"PWD={SQL_PASSWORD};"
        "Encrypt=yes;"
        "TrustServerCertificate=yes;"
    )


def get_db_connection():
    conn = pyodbc.connect(build_connection_string())
    cursor = conn.cursor()
    cursor.execute("SELECT DB_NAME(), SUSER_SNAME()")
    db_name, login_name = cursor.fetchone()
    if (db_name or "").lower() in FORBIDDEN_SQL_DATABASES or (login_name or "").lower() == "sa":
        conn.close()
        raise Exception(
            f"Refusing session in system database or as sa "
            f"(database={db_name!r}, login={login_name!r}). Connect to TAG as tag_sql."
        )
    return conn


def get_token_columns(base_url):
    """Return the column names for the given base_url"""
    if base_url == base_primary:
        return "token_access_primary", "token_refresh_primary", "token_exp_primary"
    else:
        return "token_access_secondary", "token_refresh_secondary", "token_exp_secondary"


def load_token(base_url):
    try:
        access_col, refresh_col, exp_col = get_token_columns(base_url)

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(f"SELECT {access_col}, {refresh_col}, {exp_col} FROM dbo.mcs_admin WHERE id = 1")
        row = cursor.fetchone()
        conn.close()

        if not row or not row[0]:
            return None

        token_access, token_refresh, token_exp = row
        exp = int(token_exp) if token_exp else 0

        if exp and exp > time.time() + 60:
            return {
                "access_token": token_access,
                "refresh_token": token_refresh,
                "exp": exp
            }
    except Exception as e:
        print(f"Token load error: {e}")

    return None


def save_token(access_token, refresh_token, base_url):
    try:
        exp = get_jwt_exp(access_token)
        access_col, refresh_col, exp_col = get_token_columns(base_url)

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(f"""
            UPDATE dbo.mcs_admin 
            SET {access_col} = ?, {refresh_col} = ?, {exp_col} = ?
            WHERE id = 1
        """, (access_token, refresh_token, int(exp)))
        conn.commit()
        conn.close()
        server = "PRIMARY" if base_url == base_primary else "SECONDARY"
        print(f"Token saved to database ({server})")
    except Exception as e:
        print(f"Token save error: {e}")
        raise


def login(base_url):
    print(f"Logging in to {base_url}/api/5.1/auth/login ...")
    url = f"{base_url}/api/5.1/auth/login"
    r = requests.post(
        url,
        json={"username": username, "password": password},
        headers={"accept": "application/json", "content-type": "application/json"},
        verify=False,
        timeout=10
    )
    r.raise_for_status()
    data = r.json()["data"]
    save_token(data["access_token"], data["refresh_token"], base_url)
    return data["access_token"]


def refresh_token(base_url, refresh_token_str):
    print("Refreshing access token...")
    url = f"{base_url}/api/5.1/auth/token/refresh"
    r = requests.post(
        url,
        json={"refresh_token": refresh_token_str},
        headers={"accept": "application/json", "content-type": "application/json"},
        verify=False,
        timeout=10
    )
    if r.status_code >= 400:
        raise Exception("Refresh failed")
    data = r.json()["data"]
    save_token(data["access_token"], data["refresh_token"], base_url)
    return data["access_token"]


# === Global token cache ===
_cached_tokens = {}
_refresh_tokens = {}


def get_valid_token(base_url):
    global _cached_tokens, _refresh_tokens

    cache = load_token(base_url)
    if cache:
        _cached_tokens[base_url] = cache["access_token"]
        _refresh_tokens[base_url] = cache["refresh_token"]

    if base_url in _refresh_tokens:
        try:
            _cached_tokens[base_url] = refresh_token(base_url, _refresh_tokens[base_url])
            return _cached_tokens[base_url]
        except:
            print("Refresh failed, will try login")

    try:
        _cached_tokens[base_url] = login(base_url)
        cache = load_token(base_url)
        if cache:
            _refresh_tokens[base_url] = cache["refresh_token"]
        return _cached_tokens[base_url]
    except Exception as e:
        print(f"Login failed on {base_url}: {e}")
        raise Exception("Could not authenticate to MCS")


def bearer_token(base_url):
    global _cached_tokens
    if base_url not in _cached_tokens or not _cached_tokens[base_url]:
        _cached_tokens[base_url] = get_valid_token(base_url)
    return _cached_tokens[base_url]


def send_api_get_call(full_path, base_url=base_primary):
    global _cached_tokens

    url = base_url + full_path
    headers = {
        "Authorization": f"Bearer {bearer_token(base_url)}",
        "Accept": "application/json"
    }

    try:
        r = requests.get(url, headers=headers, verify=False, timeout=60)
        if r.status_code == 401:
            print("401 Unauthorized → forcing token refresh")
            _cached_tokens[base_url] = None
            headers["Authorization"] = f"Bearer {bearer_token(base_url)}"
            r = requests.get(url, headers=headers, verify=False, timeout=60)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.HTTPError as e:
        if "401" in str(e):
            print("Still 401 after retry → trying secondary")
            return send_api_get_call(full_path, base_secondary)
        raise


# === API Functions ===
def get_all_channels_stats():
    """Fetch all channel statistics from MCS API"""
    try:
        print("Fetching channel stats from primary...")
        return send_api_get_call("/api/5.1/channels/status")
    except Exception as e:
        print(f"Primary failed ({e}) → trying secondary")
        return send_api_get_call("/api/5.1/channels/status", base_secondary)


def is_alarm_source(label):
    """Only alarm on sources whose label ends with _A, _B, _C or _D."""
    return str(label or "").endswith(("_A", "_B", "_C", "_D"))


def find_aac_latm_sources(api_response):
    """Return _A/_B/_C/_D sources that have at least one audio component using AAC LATM."""
    items = api_response.get("data", []) if isinstance(api_response, dict) else api_response
    if not isinstance(items, list):
        return []

    affected = []
    for source in items:
        label = source.get("label")
        if not is_alarm_source(label):
            continue
        status = source.get("status") or {}
        components = status.get("components") or []
        latm_audio = []
        for component in components:
            if str(component.get("content_type", "")).lower() != "audio":
                continue
            codec = str(component.get("codec") or "")
            if "LATM" in codec.upper():
                latm_audio.append(component)
        if latm_audio:
            affected.append({
                "label": label,
                "uuid": source.get("uuid"),
                "device": source.get("device"),
                "audio": latm_audio,
            })
    return affected


def format_latm_findings(affected):
    """Build source-name + PID lines for logs and Teams."""
    lines = []
    for source in affected:
        name = source.get("label") or source.get("uuid") or "unknown source"
        pids = ", ".join(f"PID {comp.get('pid')}" for comp in source["audio"])
        lines.append(f"{name} — {pids}")
    return lines


def post_latm_sources_to_teams(affected):
    """Post source names and LATM PIDs to Teams. No-op when the list is empty."""
    if not affected:
        return

    if not TEAMS_WEBHOOK_URL:
        print("TEAMS_WEBHOOK_URL is not set — skipping Teams post")
        return

    lines = format_latm_findings(affected)
    text = (
        f"{len(affected)} source(s) using AAC LATM:\n\n"
        + "\n".join(f"- {line}" for line in lines)
    )
    facts = []
    for source in affected:
        name = source.get("label") or source.get("uuid") or "unknown source"
        pids = ", ".join(f"PID {comp.get('pid')}" for comp in source["audio"])
        facts.append({"title": name, "value": pids})

    payload = {
        "text": text,
        "title": "AAC LATM codec detected",
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "text": "AAC LATM codec detected",
                        },
                        {
                            "type": "TextBlock",
                            "text": "The following sources contain LATM audio, these lines will need normalised if not in use or escalated to supplier if for an upcoming event:",
                            "wrap": True,
                        },
                        {
                            "type": "FactSet",
                            "facts": facts,
                        },
                    ],
                },
            }
        ],
    }
    r = requests.post(TEAMS_WEBHOOK_URL, json=payload, timeout=15)
    r.raise_for_status()
    print(f"Posted {len(affected)} AAC LATM source(s) to Teams")


PTS_METRIC_LABELS = (
    ("pts_interval", "pts_interval"),
    ("pts_pcr_gap", "pts_pcr_gap"),
)


def pts_field_threshold(field):
    if field == "pts_pcr_gap":
        return PTS_PCR_GAP_THRESHOLD
    return PTS_INTERVAL_THRESHOLD


def parse_pts_metric(component, field):
    """Return a numeric PTS timing field, or None if missing/unparseable."""
    raw = component.get(field)
    if raw is None or raw == "":
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def format_pts_value(value):
    if value == int(value):
        return str(int(value))
    return str(value)


def high_pts_metrics(component):
    """Return (field, label, value) tuples that exceed that field's threshold."""
    exceeded = []
    for field, label in PTS_METRIC_LABELS:
        value = parse_pts_metric(component, field)
        if value is not None and value > pts_field_threshold(field):
            exceeded.append((field, label, value))
    return exceeded


def format_pts_pid_summary(video_components):
    parts = []
    for comp in video_components:
        pid = comp.get("pid")
        exceeded = high_pts_metrics(comp)
        if not exceeded:
            parts.append(f"PID {pid}")
            continue
        metrics = ", ".join(
            f"{label} {format_pts_value(value)} ms" for _, label, value in exceeded
        )
        parts.append(f"PID {pid}: {metrics}")
    return ", ".join(parts)


def find_high_pts_sources(api_response):
    """Return _A/_B/_C/_D sources with video PTS interval or PTS-PCR gap over their thresholds."""
    items = api_response.get("data", []) if isinstance(api_response, dict) else api_response
    if not isinstance(items, list):
        return []

    affected = []
    for source in items:
        label = source.get("label")
        if not is_alarm_source(label):
            continue
        status = source.get("status") or {}
        components = status.get("components") or []
        high_pts_video = []
        for component in components:
            if str(component.get("content_type", "")).lower() != "video":
                continue
            if high_pts_metrics(component):
                high_pts_video.append(component)
        if high_pts_video:
            affected.append({
                "label": label,
                "uuid": source.get("uuid"),
                "device": source.get("device"),
                "video": high_pts_video,
            })
    return affected


def format_pts_findings(affected):
    """Build source-name + PID/interval lines for logs and Teams."""
    lines = []
    for source in affected:
        name = source.get("label") or source.get("uuid") or "unknown source"
        lines.append(f"{name} — {format_pts_pid_summary(source['video'])}")
    return lines


def post_pts_sources_to_teams(affected):
    """Post source names, video PIDs, and over-threshold PTS timings to Teams. No-op when empty."""
    if not affected:
        return

    if not TEAMS_WEBHOOK_URL:
        print("TEAMS_WEBHOOK_URL is not set — skipping Teams post")
        return

    interval_text = format_pts_value(PTS_INTERVAL_THRESHOLD)
    pcr_gap_text = format_pts_value(PTS_PCR_GAP_THRESHOLD)
    title = "Video PTS timing over threshold"
    lines = format_pts_findings(affected)
    text = (
        f"{len(affected)} source(s) with video pts_interval over {interval_text} ms "
        f"or pts_pcr_gap over {pcr_gap_text} ms:\n\n"
        + "\n".join(f"- {line}" for line in lines)
    )
    facts = []
    for source in affected:
        name = source.get("label") or source.get("uuid") or "unknown source"
        facts.append({"title": name, "value": format_pts_pid_summary(source["video"])})

    payload = {
        "text": text,
        "title": title,
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        {
                            "type": "TextBlock",
                            "size": "Medium",
                            "weight": "Bolder",
                            "text": title,
                        },
                        {
                            "type": "TextBlock",
                            "text": (
                                "The following sources have a video PID pts_interval over "
                                f"{interval_text} ms or pts_pcr_gap over {pcr_gap_text} ms. "
                                "Investigate these lines or escalate to the supplier if they are "
                                "for an upcoming event:"
                            ),
                            "wrap": True,
                        },
                        {
                            "type": "FactSet",
                            "facts": facts,
                        },
                    ],
                },
            }
        ],
    }
    r = requests.post(TEAMS_WEBHOOK_URL, json=payload, timeout=15)
    r.raise_for_status()
    print(f"Posted {len(affected)} high PTS-timing source(s) to Teams")


def send_heartbeat():
    """Tell the heartbeat monitor this run succeeded and when the next one is due."""
    if not HEARTBEAT_URL:
        print("HEARTBEAT_URL is not set — skipping heartbeat")
        return

    now = datetime.now(timezone.utc)
    next_expected = now + timedelta(seconds=POLL_INTERVAL)
    payload = {
        "name": HEARTBEAT_NAME,
        "current_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "next_expected_utc": next_expected.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    headers = {"Content-Type": "application/json"}
    if HEARTBEAT_API_KEY:
        headers["X-API-Key"] = HEARTBEAT_API_KEY

    try:
        r = requests.post(HEARTBEAT_URL, json=payload, headers=headers, timeout=10)
        r.raise_for_status()
        print(f"Heartbeat sent (next expected {payload['next_expected_utc']})")
    except Exception as e:
        print(f"Heartbeat failed: {e}")


def run_checks():
    response = get_all_channels_stats()
    latm_affected = find_aac_latm_sources(response)
    pts_affected = find_high_pts_sources(response)
    if not latm_affected and not pts_affected:
        print(f"Nothing found, sleeping for {int(POLL_INTERVAL / 60)} minutes")
        return [], []

    for line in format_latm_findings(latm_affected):
        print(line)
    post_latm_sources_to_teams(latm_affected)

    for line in format_pts_findings(pts_affected):
        print(line)
    post_pts_sources_to_teams(pts_affected)
    return latm_affected, pts_affected


if __name__ == "__main__":
    run_once = "--once" in sys.argv
    while True:
        try:
            run_checks()
            send_heartbeat()
        except Exception as e:
            print(f"LATM check failed: {e}")
        if run_once:
            break
        time.sleep(POLL_INTERVAL)

