from __future__ import annotations

import hashlib
import json
import os
import re
import time
import traceback
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pprint import pformat
from typing import Dict, Tuple

import requests
from dotenv import load_dotenv
from flask import Flask, render_template, request

load_dotenv()

app = Flask(__name__)

ROUTER_BASE_URL = os.getenv("ROUTER_BASE_URL", "http://192.168.1.1")
ROUTER_USERNAME = os.getenv("ROUTER_USERNAME", "")
ROUTER_PASSWORD = os.getenv("ROUTER_PASSWORD", "")
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "10"))
DEBUG_LOG_TRUNCATE = int(os.getenv("DEBUG_LOG_TRUNCATE", "4000"))
FLASK_HOST = os.getenv("FLASK_HOST", "0.0.0.0")
FLASK_PORT = int(os.getenv("FLASK_PORT", "5000"))
PON_MENU_TAG = os.getenv("PON_MENU_TAG", "ponopticalinfo")
PON_MENU_LOCATION = os.getenv("PON_MENU_LOCATION", "0")
PON_MENU_PREFETCH_ENABLED = os.getenv("PON_MENU_PREFETCH_ENABLED", "true").lower() in {
    "1",
    "true",
    "yes",
    "on",
}


class RouterError(Exception):
    pass


if not ROUTER_USERNAME or not ROUTER_PASSWORD:
    raise RouterError(
        "Missing router credentials. Set ROUTER_USERNAME and ROUTER_PASSWORD in environment variables or a .env file."
    )


@dataclass
class RouterSnapshot:
    values: Dict[str, str]
    sid: str
    session_token: str | None = None


def debug_log(title: str, data) -> None:
    print(f"\n===== {title} =====")
    if isinstance(data, (dict, list, tuple)):
        print(pformat(data))
    else:
        text = str(data)
        if len(text) > DEBUG_LOG_TRUNCATE:
            text = text[:DEBUG_LOG_TRUNCATE] + "\n... [truncated] ..."
        print(text)
    print(f"===== END {title} =====\n")


def dump_session_cookies(session: requests.Session) -> Dict[str, str]:
    return requests.utils.dict_from_cookiejar(session.cookies)


def log_response(label: str, response: requests.Response) -> None:
    debug_log(
        f"{label} RESPONSE META",
        {
            "status_code": response.status_code,
            "reason": response.reason,
            "url": response.url,
            "headers": dict(response.headers),
            "cookies": response.cookies.get_dict(),
        },
    )
    debug_log(f"{label} RESPONSE BODY", response.text)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def parse_login_token(xml_text: str) -> str:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise RouterError(f"Failed to parse login token XML: {exc}") from exc

    token = (root.text or "").strip()
    if not token:
        raise RouterError("Router login token response was empty.")
    return token


def build_optical_url() -> str:
    return f"{ROUTER_BASE_URL}/?_type=menuData&_tag=optical_info_lua.lua&_={int(time.time() * 1000)}"


def build_pon_optical_menu_view_url() -> str:
    return (
        f"{ROUTER_BASE_URL}/?_type=menuView&_tag={PON_MENU_TAG}"
        f"&Menu3Location={PON_MENU_LOCATION}&_={int(time.time() * 1000)}"
    )


def parse_login_response(text: str) -> Dict[str, object]:
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise RouterError(f"Failed to parse login JSON response: {exc}") from exc


def extract_session_tmp_token(html_text: str) -> str | None:
    match = re.search(r'var\s+_sessionTmpToken\s*=\s*"([^"]+)"', html_text)
    if not match:
        return None
    raw = match.group(1)
    try:
        return bytes(raw, "utf-8").decode("unicode_escape")
    except Exception:
        return raw


def fetch_login_token(session: requests.Session) -> str:
    url = f"{ROUTER_BASE_URL}/?_type=loginData&_tag=login_token&_={int(time.time() * 1000)}"
    headers = {
        "X-Requested-With": "XMLHttpRequest",
        "Referer": f"{ROUTER_BASE_URL}/",
        "Accept": "*/*",
    }
    debug_log(
        "LOGIN TOKEN REQUEST",
        {
            "method": "GET",
            "url": url,
            "headers": headers,
            "session_cookies_before": dump_session_cookies(session),
        },
    )
    response = session.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
    log_response("LOGIN TOKEN", response)
    response.raise_for_status()
    token = parse_login_token(response.text)
    debug_log("PARSED LOGIN TOKEN", token)
    debug_log("SESSION COOKIES AFTER LOGIN TOKEN", dump_session_cookies(session))
    return token


def login(session: requests.Session) -> tuple[str, str | None]:
    session.cookies.set("_TESTCOOKIESUPPORT", "1", path="/")
    debug_log("INITIAL SESSION COOKIES", dump_session_cookies(session))

    bootstrap_url = f"{ROUTER_BASE_URL}/"
    debug_log(
        "BOOTSTRAP REQUEST",
        {
            "method": "GET",
            "url": bootstrap_url,
            "headers": {},
            "session_cookies_before": dump_session_cookies(session),
        },
    )
    bootstrap = session.get(bootstrap_url, timeout=REQUEST_TIMEOUT)
    log_response("BOOTSTRAP", bootstrap)
    bootstrap.raise_for_status()
    debug_log("SESSION COOKIES AFTER BOOTSTRAP", dump_session_cookies(session))

    login_token = fetch_login_token(session)
    hashed_password = sha256_hex(ROUTER_PASSWORD + login_token)
    debug_log(
        "LOGIN HASH INPUTS",
        {
            "username": ROUTER_USERNAME,
            "plain_password": ROUTER_PASSWORD,
            "login_token": login_token,
            "hashed_password": hashed_password,
        },
    )

    login_url = f"{ROUTER_BASE_URL}/?_type=loginData&_tag=login_entry"
    login_headers = {
        "X-Requested-With": "XMLHttpRequest",
        "Referer": f"{ROUTER_BASE_URL}/",
        "Origin": ROUTER_BASE_URL,
        "Accept": "application/json, text/javascript, */*; q=0.01",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
    }
    login_data = {
        "action": "login",
        "Password": hashed_password,
        "Username": ROUTER_USERNAME,
        "_sessionTOKEN": login_token,
    }
    debug_log(
        "LOGIN REQUEST",
        {
            "method": "POST",
            "url": login_url,
            "headers": login_headers,
            "data": login_data,
            "session_cookies_before": dump_session_cookies(session),
        },
    )
    response = session.post(
        login_url,
        headers=login_headers,
        data=login_data,
        timeout=REQUEST_TIMEOUT,
    )
    log_response("LOGIN", response)
    response.raise_for_status()

    login_json = parse_login_response(response.text)
    debug_log("PARSED LOGIN JSON", login_json)

    sid = session.cookies.get("SID")
    debug_log("SESSION COOKIES AFTER LOGIN", dump_session_cookies(session))
    if not sid:
        raise RouterError("Router login did not return SID cookie.")

    post_login_headers = {
        "Referer": f"{ROUTER_BASE_URL}/",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }
    debug_log(
        "POST LOGIN ROOT REQUEST",
        {
            "method": "GET",
            "url": bootstrap_url,
            "headers": post_login_headers,
            "session_cookies_before": dump_session_cookies(session),
        },
    )
    post_login_root = session.get(
        bootstrap_url,
        headers=post_login_headers,
        timeout=REQUEST_TIMEOUT,
    )
    log_response("POST LOGIN ROOT", post_login_root)
    post_login_root.raise_for_status()
    debug_log("SESSION COOKIES AFTER POST LOGIN ROOT", dump_session_cookies(session))

    page_session_token = extract_session_tmp_token(post_login_root.text)
    debug_log(
        "SESSION TOKEN COMPARISON",
        {
            "login_response_sess_token": login_json.get("sess_token"),
            "page_session_tmp_token": page_session_token,
        },
    )

    sid = session.cookies.get("SID")
    if not sid:
        raise RouterError("Router session SID disappeared after post-login root fetch.")

    debug_log("FINAL LOGIN SID", sid)
    return sid, page_session_token


def parse_instance(instance: ET.Element) -> Dict[str, str]:
    values: Dict[str, str] = {}
    children = list(instance)
    for index in range(0, len(children), 2):
        if index + 1 >= len(children):
            break
        if children[index].tag == "ParaName" and children[index + 1].tag == "ParaValue":
            values[(children[index].text or "").strip()] = (children[index + 1].text or "").strip()
    return values


def parse_optical_xml(xml_text: str) -> Dict[str, str]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise RouterError(f"Failed to parse optical XML: {exc}") from exc

    result = {
        "Current": "N/A",
        "Volt": "N/A",
        "RxPower": "N/A",
        "Temp": "N/A",
        "TxPower": "N/A",
        "LosInfo": "N/A",
        "OnuId": "N/A",
        "RegStatus": "N/A",
    }

    optical = root.find("./OBJ_PON_OPTICALPARA_ID/Instance")
    if optical is not None:
        result.update({k: v for k, v in parse_instance(optical).items() if k in result})

    for obj_tag, key in [
        ("OBJ_LOS_INFO_ID", "LosInfo"),
        ("OBJ_PONONUID_ID", "OnuId"),
        ("OBJ_GPONREGSTATUS_ID", "RegStatus"),
    ]:
        instance = root.find(f"./{obj_tag}/Instance")
        if instance is not None:
            result.update({k: v for k, v in parse_instance(instance).items() if k == key})

    return result


def fetch_router_snapshot() -> RouterSnapshot:
    session = requests.Session()
    sid, session_token = login(session)

    if PON_MENU_PREFETCH_ENABLED:
        menu_view_url = build_pon_optical_menu_view_url()
        menu_view_headers = {
            "X-Requested-With": "XMLHttpRequest",
            "Referer": f"{ROUTER_BASE_URL}/",
            "Accept": "*/*",
        }
        debug_log(
            "PON OPTICAL MENU VIEW REQUEST",
            {
                "method": "GET",
                "url": menu_view_url,
                "headers": menu_view_headers,
                "session_cookies_before": dump_session_cookies(session),
                "page_session_tmp_token": session_token,
                "pon_menu_tag": PON_MENU_TAG,
                "pon_menu_location": PON_MENU_LOCATION,
            },
        )
        menu_view_response = session.get(
            menu_view_url,
            headers=menu_view_headers,
            timeout=REQUEST_TIMEOUT,
        )
        log_response("PON OPTICAL MENU VIEW", menu_view_response)
        if menu_view_response.status_code == 404:
            debug_log(
                "PON OPTICAL MENU VIEW SKIPPED",
                {
                    "reason": "Router returned 404 for configured menuView path.",
                    "pon_menu_tag": PON_MENU_TAG,
                    "pon_menu_location": PON_MENU_LOCATION,
                },
            )
        else:
            menu_view_response.raise_for_status()

    optical_url = build_optical_url()
    optical_headers = {
        "X-Requested-With": "XMLHttpRequest",
        "Referer": f"{ROUTER_BASE_URL}/",
        "Accept": "*/*",
    }
    debug_log(
        "OPTICAL REQUEST",
        {
            "method": "GET",
            "url": optical_url,
            "headers": optical_headers,
            "session_cookies_before": dump_session_cookies(session),
            "page_session_tmp_token": session_token,
        },
    )
    response = session.get(
        optical_url,
        headers=optical_headers,
        timeout=REQUEST_TIMEOUT,
    )
    log_response("OPTICAL", response)
    response.raise_for_status()

    values = parse_optical_xml(response.text)
    debug_log("PARSED OPTICAL VALUES", values)
    return RouterSnapshot(values=values, sid=sid, session_token=session_token)


def load_dashboard() -> Tuple[Dict[str, str], str | None, str | None]:
    try:
        snapshot = fetch_router_snapshot()
        return snapshot.values, snapshot.sid, None
    except requests.RequestException as exc:
        debug_log("REQUEST EXCEPTION", traceback.format_exc())
        if exc.response is not None:
            log_response("FAILED REQUEST", exc.response)
        return {}, None, f"HTTP error while communicating with router: {exc}"
    except RouterError as exc:
        debug_log("ROUTER ERROR", traceback.format_exc())
        return {}, None, str(exc)
    except Exception as exc:
        debug_log("UNEXPECTED ERROR", traceback.format_exc())
        return {}, None, f"Unexpected error: {exc}"


@app.route("/", methods=["GET"])
def index():
    values, sid, error = load_dashboard()
    return render_template("index.html", values=values, sid=sid, error=error)


@app.route("/refresh", methods=["POST"])
def refresh():
    values, sid, error = load_dashboard()
    return render_template("index.html", values=values, sid=sid, error=error)


if __name__ == "__main__":
    debug_log(
        "APP CONFIG",
        {
            "router_base_url": ROUTER_BASE_URL,
            "router_username": ROUTER_USERNAME,
            "request_timeout": REQUEST_TIMEOUT,
            "flask_host": FLASK_HOST,
            "flask_port": FLASK_PORT,
            "pon_menu_tag": PON_MENU_TAG,
            "pon_menu_location": PON_MENU_LOCATION,
            "pon_menu_prefetch_enabled": PON_MENU_PREFETCH_ENABLED,
        },
    )
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=True)

