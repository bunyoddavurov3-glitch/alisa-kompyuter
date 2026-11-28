import os
import secrets
import time
import threading
import json
import base64
import hashlib
import hmac
from collections import deque
from urllib.parse import urlencode
from flask import Flask, request, jsonify, redirect, render_template_string

app = Flask(__name__)

AGENT_SECRET = os.environ.get("AGENT_SECRET", "")
CLIENT_ID = os.environ.get("OAUTH_CLIENT_ID", "alisa-kompyuter")
CLIENT_SECRET = os.environ.get("OAUTH_CLIENT_SECRET", "")
TOKEN_SECRET = (os.environ.get("OAUTH_TOKEN_SECRET") or AGENT_SECRET or CLIENT_SECRET).encode("utf-8")

DEVICE_ID = "windows_pc"
DEVICE_NAME = "Kompyuter"

AUTH_CODES = {}
ACCESS_TOKENS = {}
REFRESH_TOKENS = {}
COMMAND_QUEUE = deque()
QUEUE_LOCK = threading.Lock()
LAST_AGENT_POLL = 0.0

TIMER_LOCK = threading.Lock()
TIMER_UNTIL = None
TIMER_MINUTES = None


def make_code():
    return secrets.token_urlsafe(32)


def make_legacy_token():
    return secrets.token_urlsafe(48)


def request_id():
    return request.headers.get("X-Request-Id", secrets.token_hex(16))


def agent_is_online():
    control=app.extensions.get("pc_control")
    return bool(control and control.online()) or (LAST_AGENT_POLL > 0 and (time.time() - LAST_AGENT_POLL) < 15)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def make_signed_token(kind, user_id, scope, expires_at):
    if not TOKEN_SECRET:
        return make_legacy_token()
    payload = {"kind": kind, "user_id": user_id, "scope": scope or "", "exp": int(expires_at), "v": 1}
    raw = _b64(json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    signature = hmac.new(TOKEN_SECRET, raw.encode("ascii"), hashlib.sha256).digest()
    return raw + "." + _b64(signature)


def verify_signed_token(token, expected_kind):
    if not TOKEN_SECRET or not token or "." not in token:
        return None
    try:
        raw, signature = token.rsplit(".", 1)
        expected = hmac.new(TOKEN_SECRET, raw.encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _unb64(signature)):
            return None
        payload = json.loads(_unb64(raw).decode("utf-8"))
        if payload.get("kind") != expected_kind or int(payload.get("exp", 0)) <= int(time.time()) or not payload.get("user_id"):
            return None
        return payload
    except (ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def check_access_token():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return False, None
    token = header[7:].strip()
    signed = verify_signed_token(token, "access")
    if signed:
        return True, signed
    data = ACCESS_TOKENS.get(token)
    if not data:
        return False, None
    if time.time() > data["expires_at"]:
        ACCESS_TOKENS.pop(token, None)
        return False, None
    return True, data


def check_agent_secret():
    token = request.headers.get("X-Agent-Token", "")
    return bool(AGENT_SECRET) and secrets.compare_digest(token, AGENT_SECRET)


def oauth_error(message, status=400):
    return jsonify({"error": message}), status


def yandex_unauthorized():
    return jsonify({"error_code": "UNAUTHORIZED", "error_message": "Invalid access token"}), 401


def action_response(device_id, capability_type, instance, status, error_code=None, error_message=None):
    result = {"status": status}
    if error_code:
        result["error_code"] = error_code
    if error_message:
        result["error_message"] = error_message
    return jsonify({"request_id": request_id(), "payload": {"devices": [{"id": device_id, "capabilities": [{"type": capability_type, "state": {"instance": instance, "action_result": result}}]}]}})


def queue_command(command, **extra):
    control=app.extensions.get("pc_control")
    if control and command in {"play","pause","play_pause","stop","next","previous","mute","unmute","volume_set","volume_up","volume_down"}:
        if not control.online():return False
        if control.telemetry.get("agent_version")=="3.1":
            try:
                data=extra.copy()
                if command=="mute" and data.get("value") is False:command="unmute"
                control.execute(command,control.validate(command,data))
                return True
            except ValueError:return False
        if command in {"play","pause"}:return False
    item = {"command": command, "created_at": time.time()}
    item.update(extra)
    with QUEUE_LOCK:
        while COMMAND_QUEUE and time.time()-COMMAND_QUEUE[0]["created_at"]>30: COMMAND_QUEUE.popleft()
        if len(COMMAND_QUEUE)>=64: COMMAND_QUEUE.popleft()
        COMMAND_QUEUE.append(item)
    control=app.extensions.get("pc_control")
    if control:control.touch();control.wake_poll()
    print(f"Yandex: {command} buyrug'i navbatga qo'shildi", flush=True)
    return True


def set_timer(minutes):
    global TIMER_UNTIL, TIMER_MINUTES
    with TIMER_LOCK:
        TIMER_MINUTES = int(minutes)
        TIMER_UNTIL = time.time() + int(minutes) * 60


def cancel_timer():
    global TIMER_UNTIL, TIMER_MINUTES
    with TIMER_LOCK:
        TIMER_UNTIL = None
        TIMER_MINUTES = None


def timer_state():
    global TIMER_UNTIL, TIMER_MINUTES
    with TIMER_LOCK:
        if TIMER_UNTIL is None:
            return None, None
        remaining = max(0, int(TIMER_UNTIL - time.time()))
        if remaining <= 0:
            TIMER_UNTIL = None
            TIMER_MINUTES = None
            return None, None
        return remaining, TIMER_MINUTES


@app.route("/", methods=["GET", "HEAD"])
def home():
    return "Alisa Kompyuter serveri ishlayapti", 200


@app.route("/health", methods=["GET"])
def health():
    remaining, minutes = timer_state()
    return jsonify({"status": "ok", "device": DEVICE_ID, "agent_online": agent_is_online(), "timer_active": remaining is not None, "timer_remaining_seconds": remaining or 0, "timer_minutes": minutes or 0})


@app.route("/oauth/authorize", methods=["GET","POST"])
def oauth_authorize():
    # Existing signed access/refresh tokens remain valid. New linking requires owner consent.
    args=request.values
    if args.get("response_type") != "code":
        return oauth_error("unsupported_response_type")
    if args.get("client_id") != CLIENT_ID:
        return oauth_error("invalid_client", 401)
    redirect_uri=args.get("redirect_uri")
    if redirect_uri!="https://social.yandex.net/broker/redirect":
        return oauth_error("invalid_redirect_uri")
    pin=os.getenv("OAUTH_LINK_PIN","")
    if not pin:
        return oauth_error("New account linking disabled; configure OAUTH_LINK_PIN",403)
    if request.method=="GET":
        html="""<!doctype html><meta charset=utf-8><title>PC Control</title>
        <h2>Alisa — egasi tasdiqlashi</h2><form method=post action="/oauth/authorize">
        {% for k,v in args.items() %}<input type=hidden name="{{k}}" value="{{v}}">{% endfor %}
        <label>Maxfiy ulash kaliti <input type=password name=owner_pin required autocomplete=current-password></label>
        <button>Ulash</button></form>"""
        response=app.make_response(render_template_string(html,args={k:args.get(k,"") for k in ("client_id","response_type","redirect_uri","state","scope")}))
        response.headers["Cache-Control"]="no-store"
        response.headers["X-Frame-Options"]="DENY"
        return response
    if not secrets.compare_digest(args.get("owner_pin","").encode(),pin.encode()):
        return oauth_error("access_denied",403)
    requested_scope=args.get("scope","")
    state=args.get("state","")
    now=time.time()
    for old,value in list(AUTH_CODES.items()):
        if now-value["created_at"]>600:AUTH_CODES.pop(old,None)
    if len(AUTH_CODES)>=128:return oauth_error("temporarily_unavailable",503)
    code=make_code()
    AUTH_CODES[code]={"client_id":CLIENT_ID,"scope":requested_scope,"redirect_uri":redirect_uri,"created_at":now}
    params={"code":code,"client_id":CLIENT_ID,"scope":requested_scope}
    if state:params["state"]=state
    return redirect(redirect_uri+"?"+urlencode(params))


@app.route("/oauth/token", methods=["POST"])
def oauth_token():
    grant_type = request.form.get("grant_type", "")
    client_id = request.form.get("client_id", "")
    client_secret = request.form.get("client_secret", "")
    if not client_id:
        basic = request.authorization
        if basic:
            client_id, client_secret = basic.username or "", basic.password or ""
    if client_id != CLIENT_ID:
        return oauth_error("invalid_client", 401)
    if not CLIENT_SECRET or not secrets.compare_digest(client_secret.encode(),CLIENT_SECRET.encode()):
        return oauth_error("invalid_client", 401)

    if grant_type == "authorization_code":
        code = request.form.get("code", "")
        data = AUTH_CODES.pop(code, None)
        if not data or time.time() - data["created_at"] > 600 or (request.form.get("redirect_uri") and request.form.get("redirect_uri") != data["redirect_uri"]):
            return oauth_error("invalid_grant")
        user_id = "windows_user"
        scope = data.get("scope", "")
        access_expires = time.time() + 30 * 24 * 60 * 60
        access_token = make_signed_token("access", user_id, scope, access_expires)
        refresh_token = make_signed_token("refresh", user_id, scope, time.time() + 180 * 24 * 60 * 60)
        ACCESS_TOKENS[access_token] = {"user_id": user_id, "scope": scope, "expires_at": access_expires}
        REFRESH_TOKENS[refresh_token] = {"user_id": user_id, "scope": scope}
        return jsonify({"access_token": access_token, "token_type": "Bearer", "expires_in": 2592000, "refresh_token": refresh_token})

    if grant_type == "refresh_token":
        refresh_token = request.form.get("refresh_token", "")
        signed = verify_signed_token(refresh_token, "refresh")
        if signed:
            access_token = make_signed_token("access", signed["user_id"], signed.get("scope", ""), time.time() + 30 * 24 * 60 * 60)
            return jsonify({"access_token": access_token, "token_type": "Bearer", "expires_in": 2592000})
        data = REFRESH_TOKENS.get(refresh_token)
        if not data:
            return oauth_error("invalid_grant")
        access_token = make_signed_token("access", data["user_id"], data["scope"], time.time() + 30 * 24 * 60 * 60)
        return jsonify({"access_token": access_token, "token_type": "Bearer", "expires_in": 2592000})

    return oauth_error("unsupported_grant_type")


@app.route("/oauth/refresh", methods=["POST"])
def oauth_refresh():
    return oauth_token()


@app.route("/v1.0/user/devices", methods=["GET"])
def get_devices():
    ok, token_data = check_access_token()
    if not ok:
        return yandex_unauthorized()
    return jsonify({
        "request_id": request_id(),
        "payload": {
            "user_id": token_data["user_id"],
            "devices": [{
                "id": DEVICE_ID,
                "name": DEVICE_NAME,
                "description": "Windows kompyuter",
                "room": "Xona",
                "type": "devices.types.media_device.tv_box",
                "status_info": {"reportable": False},
                "custom_data": {"device": DEVICE_ID},
                "capabilities": [
                    {"type": "devices.capabilities.toggle", "retrievable": False, "reportable": False, "parameters": {"instance": "pause"}},
                    {"type": "devices.capabilities.on_off", "retrievable": False, "reportable": False, "parameters": {"split": False}},
                    {"type": "devices.capabilities.toggle", "retrievable": False, "reportable": False, "parameters": {"instance": "mute"}},
                    {"type": "devices.capabilities.range", "retrievable": True, "reportable": False, "parameters": {"instance": "volume", "random_access": True, "range": {"min": 0, "max": 100, "precision": 1}, "unit": "unit.percent"}},
                    {"type": "devices.capabilities.range", "retrievable": True, "reportable": False, "parameters": {"instance": "channel", "random_access": True, "range": {"min": 1, "max": 1440, "precision": 1}}},
                    {"type": "devices.capabilities.mode", "retrievable": False, "reportable": False, "parameters": {"instance": "program", "modes": [{"value": "auto"}, {"value": "▶️⏸️"}, {"value": "⏮️"}, {"value": "⏭️"}]}}
                ],
                "properties": [],
                "device_info": {"manufacturer": "Windows", "model": "Windows PC", "sw_version": "1.2"}
            }]
        }
    })


@app.route("/v1.0/user/devices/query", methods=["POST"])
def query_devices():
    ok, _ = check_access_token()
    if not ok:
        return yandex_unauthorized()
    body = request.get_json(silent=True) or {}
    online = agent_is_online()
    remaining, minutes = timer_state()
    devices = []
    for device in body.get("devices", []):
        capabilities = [{"type": "devices.capabilities.on_off", "state": {"instance": "on", "value": online}}]
        control=app.extensions.get("pc_control")
        if online and control and control.online():
            t=control.telemetry
            m=t.get("media") or {}
            if m.get("status") in {"playing","paused","stopped"}:
                capabilities.append({"type":"devices.capabilities.toggle","state":{"instance":"pause","value":m["status"]!="playing"}})
            if type(t.get("muted")) is bool:
                capabilities.append({"type":"devices.capabilities.toggle","state":{"instance":"mute","value":t["muted"]}})
            if type(t.get("volume")) is int:
                capabilities.append({"type":"devices.capabilities.range","state":{"instance":"volume","value":t["volume"]}})
        if remaining is not None:
            capabilities.append({"type": "devices.capabilities.range", "state": {"instance": "channel", "value": max(1, int((remaining + 59) / 60))}})
        else:
            capabilities.append({"type": "devices.capabilities.range", "state": {"instance": "channel", "value": 0}})
        devices.append({"id": device.get("id", DEVICE_ID), "capabilities": capabilities})
    return jsonify({"request_id": request_id(), "payload": {"devices": devices}})


@app.route("/v1.0/user/devices/action", methods=["POST"])
def device_action():
    ok, _ = check_access_token()
    if not ok:
        return yandex_unauthorized()
    body = request.get_json(silent=True) or {}
    devices = body.get("payload", {}).get("devices", [])
    if not devices:
        return jsonify({"request_id": request_id(), "payload": {"devices": []}})

    for device in devices:
        device_id = device.get("id", DEVICE_ID)
        if device_id != DEVICE_ID:
            return action_response(device_id, "devices.capabilities.on_off", "on", "ERROR", "DEVICE_NOT_FOUND", "Kompyuter qurilmasi topilmadi")

        capabilities = device.get("capabilities", [])
        pause_capability = next((c for c in capabilities if c.get("type") == "devices.capabilities.toggle" and c.get("state", {}).get("instance") == "pause"), None)
        if pause_capability is not None:
            state = pause_capability.get("state", {})
            value=state.get("value")
            if type(value) is not bool:
                return action_response(device_id,"devices.capabilities.toggle","pause","ERROR","INVALID_VALUE","Pauza qiymati noto'g'ri")
            if not queue_command("pause" if value else "play"):
                return action_response(device_id,"devices.capabilities.toggle","pause","ERROR","DEVICE_UNREACHABLE","Agent v3.1 yoki faol aloqa kerak")
            return action_response(device_id, "devices.capabilities.toggle", "pause", "DONE")

        for capability in capabilities:
            ctype = capability.get("type")
            state = capability.get("state", {})
            instance = state.get("instance")
            value = state.get("value")
            relative = state.get("relative", False)

            if ctype == "devices.capabilities.on_off" and instance == "on":
                if value is False:
                    if not agent_is_online():
                        return action_response(device_id, ctype, instance, "ERROR", "DEVICE_UNREACHABLE", "Windows agent ishlamayapti yoki kompyuter ulanmagan")
                    queue_command("shutdown")
                    return action_response(device_id, ctype, instance, "DONE")
                control=app.extensions.get("pc_control")
                if control:
                    try:
                        control.execute("pc_on",{})
                        return action_response(device_id,ctype,instance,"DONE")
                    except Exception:
                        return action_response(device_id,ctype,instance,"ERROR","DEVICE_UNREACHABLE","Alohida PC rozetkasi o'chirilgan holatda sozlanishi kerak")
                return action_response(device_id, ctype, instance, "ERROR", "INVALID_ACTION", "Kompyuterni masofadan yoqish hozircha qo'llab-quvvatlanmaydi")

            if ctype == "devices.capabilities.toggle" and instance == "mute":
                if not queue_command("mute", value=bool(value)):
                    return action_response(device_id,ctype,instance,"ERROR","DEVICE_UNREACHABLE","Agent bilan aloqa yo'q")
                return action_response(device_id, ctype, instance, "DONE")

            if ctype == "devices.capabilities.range" and instance == "volume":
                try:
                    amount = float(value)
                except (TypeError, ValueError):
                    return action_response(device_id, ctype, instance, "ERROR", "INVALID_VALUE", "Ovoz qiymati noto'g'ri")
                if relative:
                    command = "volume_up" if amount > 0 else "volume_down"
                    count = max(1, min(100, int(round(abs(amount)))))
                    if not queue_command(command, count=count):
                        return action_response(device_id,ctype,instance,"ERROR","DEVICE_UNREACHABLE","Agent bilan aloqa yo'q")
                else:
                    percent = max(0, min(100, int(round(amount))))
                    if not queue_command("volume_set", percent=percent):
                        return action_response(device_id,ctype,instance,"ERROR","DEVICE_UNREACHABLE","Agent bilan aloqa yo'q")
                return action_response(device_id, ctype, instance, "DONE")

            if ctype == "devices.capabilities.range" and instance == "channel":
                try:
                    minutes = int(round(float(value)))
                except (TypeError, ValueError):
                    return action_response(device_id, ctype, instance, "ERROR", "INVALID_VALUE", "Taymer qiymati noto'g'ri")
                if not 1 <= minutes <= 1440:
                    return action_response(device_id, ctype, instance, "ERROR", "INVALID_VALUE", "Taymer 1-1440 daqiqa oralig'ida bo'lishi kerak")
                set_timer(minutes)
                queue_command("shutdown_after", seconds=minutes * 60)
                print(f"Taymer o'rnatildi: {minutes} daqiqa", flush=True)
                return action_response(device_id, ctype, instance, "DONE")

            if ctype == "devices.capabilities.mode" and instance == "program":
                mode = str(value or "")
                if mode in ("▶️⏸️", "one", "play_pause"):
                    if not queue_command("play_pause"):
                        return action_response(device_id,ctype,instance,"ERROR","DEVICE_UNREACHABLE","Agent bilan aloqa yo'q")
                    return action_response(device_id, ctype, instance, "DONE")
                if mode in ("⏮️", "two", "previous"):
                    if not queue_command("previous"):
                        return action_response(device_id,ctype,instance,"ERROR","DEVICE_UNREACHABLE","Agent bilan aloqa yo'q")
                    return action_response(device_id, ctype, instance, "DONE")
                if mode in ("⏭️", "three", "next"):
                    if not queue_command("next"):
                        return action_response(device_id,ctype,instance,"ERROR","DEVICE_UNREACHABLE","Agent bilan aloqa yo'q")
                    return action_response(device_id, ctype, instance, "DONE")
                if mode == "auto":
                    cancel_timer()
                    queue_command("cancel_shutdown")
                    print("Taymer bekor qilindi", flush=True)
                    return action_response(device_id, ctype, instance, "DONE")

        return action_response(device_id, "devices.capabilities.on_off", "on", "ERROR", "INVALID_ACTION", "Qo'llab-quvvatlanmagan buyruq")

    return action_response(DEVICE_ID, "devices.capabilities.on_off", "on", "ERROR", "INVALID_ACTION", "Qo'llab-quvvatlanmagan buyruq")


@app.route("/agent/poll", methods=["GET"])
def agent_poll():
    global LAST_AGENT_POLL
    if not check_agent_secret():
        return jsonify({"ok": False, "error": "Ruxsat berilmadi"}), 401
    LAST_AGENT_POLL = time.time()
    with QUEUE_LOCK:
        while COMMAND_QUEUE and time.time()-COMMAND_QUEUE[0]["created_at"]>30: COMMAND_QUEUE.popleft()
        command = COMMAND_QUEUE.popleft() if COMMAND_QUEUE else None
    if command is None:
        return jsonify({"ok": True, "command": None, "agent_online": True})
    response = {"ok": True, "command": command.get("command"), "agent_online": True}
    for key in ("hours", "seconds", "percent", "count", "value"):
        if key in command:
            response[key] = command[key]
    return jsonify(response)


@app.route("/command", methods=["POST"])
def local_command():
    if not check_agent_secret():
        return jsonify({"ok": False, "error": "Ruxsat berilmadi"}), 401
    data = request.get_json(silent=True) or {}
    command = data.get("command")
    allowed = {"shutdown", "restart", "sleep", "shutdown_after", "cancel_shutdown", "play_pause", "previous", "next", "stop", "mute", "volume_up", "volume_down", "volume_set"}
    if command not in allowed:
        return jsonify({"ok": False, "error": "Noma'lum buyruq"}), 400
    item = {"command": command, "created_at": time.time()}
    if command == "sleep":
        hours = data.get("hours", 1)
        if hours not in (1, 2):
            return jsonify({"ok": False, "error": "Faqat 1 yoki 2 soat"}), 400
        item["hours"] = hours
    elif command == "shutdown_after":
        try:
            seconds = int(data.get("seconds"))
            if seconds < 1:
                raise ValueError
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "seconds noto'g'ri"}), 400
        item["seconds"] = seconds
    elif command == "cancel_shutdown":
        cancel_timer()
    elif command == "volume_set":
        try:
            percent = int(data.get("percent"))
            if not 0 <= percent <= 100:
                raise ValueError
        except (TypeError, ValueError):
            return jsonify({"ok": False, "error": "percent 0-100 oralig'ida bo'lishi kerak"}), 400
        item["percent"] = percent
    elif command in ("volume_up", "volume_down"):
        try:
            item["count"] = max(1, min(100, int(data.get("count", 1))))
        except (TypeError, ValueError):
            item["count"] = 1
    if not queue_command(command,**{k:v for k,v in item.items() if k not in ("command","created_at")}):
        return jsonify({"ok":False,"error":"Agent bilan aloqa yo‘q"}),409
    return jsonify({"ok": True})


@app.route("/v1.0/user/unlink", methods=["POST"])
def unlink():
    return jsonify({"request_id": request_id()})


from pc_control import register as register_pc_control
register_pc_control(app)

def take_legacy_command():
    with QUEUE_LOCK:
        while COMMAND_QUEUE and time.time()-COMMAND_QUEUE[0]["created_at"]>30:COMMAND_QUEUE.popleft()
        return COMMAND_QUEUE.popleft() if COMMAND_QUEUE else None

if app.extensions.get("pc_control"):
    app.extensions["pc_control"].legacy_take=take_legacy_command

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    print("=" * 60)
    print("ALISA KOMPYUTER SERVERI")
    print("=" * 60)
    print(f"Port: {port}")
    print("Windows agent: /agent/poll")
    print("Yandex: /v1.0/user/devices/action")
    print("Til: O'zbekcha")
    print("=" * 60)
    app.run(host="0.0.0.0", port=port, debug=False)
