import os
import secrets
import time
import threading
import json
import base64
import hashlib
import hmac
import math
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
MEDIA_ID = "windows_pc_media"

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
                control.execute(command,{**control.validate(command,data),"_source":"yandex"})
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


def capability(kind, instance, retrievable=True, **params):
    return {"type":"devices.capabilities."+kind,"retrievable":retrievable,"reportable":False,"parameters":{"instance":instance,**params}}

def device_catalog():
    common={"room":"Xona","properties":[],"device_info":{"manufacturer":"Windows","model":"Windows PC","sw_version":"3.1"}}
    return [
        {**common,"id":DEVICE_ID,"name":DEVICE_NAME,"description":"Quvvat. Kanal: o'chirish daqiqasi (0 = bekor). Pauza: taymerni bekor qilish.","type":"devices.types.other","capabilities":[{"type":"devices.capabilities.on_off","retrievable":True,"reportable":False,"parameters":{"split":False}},capability("range","channel",True,random_access=True,range={"min":0,"max":1440,"precision":1}),capability("toggle","pause")]},
        {**common,"id":MEDIA_ID,"name":"Kompyuter Media","description":"ON = ijro, OFF = pauza. Kanal +/- = trek. Ovoz +/-. Kompyuter elektrini boshqarmaydi.","type":"devices.types.media_device","capabilities":[
            {"type":"devices.capabilities.on_off","retrievable":True,"reportable":False,"parameters":{"split":False}},
            capability("toggle","pause"),capability("toggle","mute"),
            capability("range","volume",random_access=False,range={"min":0,"max":100,"precision":5},unit="unit.percent"),
            capability("range","channel",False,random_access=False)
        ]}
    ]

@app.route("/v1.0/user/devices", methods=["GET"])
def get_devices():
    ok, token_data=check_access_token()
    if not ok:return yandex_unauthorized()
    return jsonify(request_id=request_id(),payload={"user_id":token_data["user_id"],"devices":device_catalog()})

def capability_state(kind,instance,value):
    return {"type":"devices.capabilities."+kind,"state":{"instance":instance,"value":value}}

@app.route("/v1.0/user/devices/query", methods=["POST"])
def query_devices():
    ok,_=check_access_token()
    if not ok:return yandex_unauthorized()
    body=request.get_json(silent=True) or {}
    control=app.extensions.get("pc_control")
    online=agent_is_online()
    t=control.telemetry if control and control.online() else {}
    m=t.get("media") or {}
    devices=[]
    for device in body.get("devices",[]):
        did=device.get("id")
        if did==DEVICE_ID:
            # Agent reachability is the best available signal, not a physical AC measurement.
            timer=control.quick_timer() if control else None
            remaining=max(0,math.ceil((timer["due"]-time.time())/60)) if timer else 0
            devices.append({"id":did,"capabilities":[capability_state("on_off","on",online),capability_state("range","channel",remaining),capability_state("toggle","pause",not bool(timer))]})
        elif did==MEDIA_ID:
            if not online:
                devices.append({"id":did,"error_code":"DEVICE_UNREACHABLE"})
                continue
            caps=[]
            status=m.get("status")
            if status in {"playing","paused","stopped","closed","opened"}:
                caps.extend([capability_state("on_off","on",status=="playing"),capability_state("toggle","pause",status!="playing")])
            if type(t.get("muted")) is bool:caps.append(capability_state("toggle","mute",t["muted"]))
            if type(t.get("volume")) is int and 0<=t["volume"]<=100:caps.append(capability_state("range","volume",t["volume"]))
            devices.append({"id":did,"capabilities":caps} if caps else {"id":did,"error_code":"DEVICE_UNREACHABLE"})
        else:devices.append({"id":did,"error_code":"DEVICE_NOT_FOUND"})
    return jsonify(request_id=request_id(),payload={"devices":devices})

class YandexActionError(Exception):
    def __init__(self,code,message):
        self.code=code;self.message=message

def dispatch_device_action(did,ctype,state):
    instance=state.get("instance")
    value=state.get("value")
    relative=state.get("relative",False)
    control=app.extensions.get("pc_control")
    def fail(code,message):raise YandexActionError(code,message)
    def boolean():
        if type(value) is not bool:fail("INVALID_VALUE","Boolean qiymat kerak")
    def media(action,**data):
        if not queue_command(action,**data):fail("DEVICE_UNREACHABLE","Agent yoki media boshqaruvi mavjud emas")
    if did==DEVICE_ID:
        if (ctype,instance)==("devices.capabilities.range","channel"):
            if relative or type(value) not in (int,float) or not math.isfinite(value) or value!=int(value) or not 0<=value<=1440:
                fail("INVALID_VALUE","Aniq daqiqa: 1–1440; 0 bekor qilish")
            if not control:fail("DEVICE_UNREACHABLE","PC Control mavjud emas")
            try:control.set_quick_timer(int(value),"yandex")
            except ValueError as e:fail("INVALID_ACTION",str(e))
            return
        if (ctype,instance)==("devices.capabilities.toggle","pause"):
            boolean()
            if not value:fail("INVALID_ACTION","Taymerni boshlash uchun Kanal raqamini kiriting")
            if not control:fail("DEVICE_UNREACHABLE","PC Control mavjud emas")
            try:control.set_quick_timer(0,"yandex")
            except ValueError as e:fail("INVALID_ACTION",str(e))
            return
        if (ctype,instance)!=("devices.capabilities.on_off","on"):
            fail("INVALID_ACTION","Kompyuter faqat quvvat boshqaruvi uchun")
        boolean()
        if not control:fail("DEVICE_UNREACHABLE","PC Control mavjud emas")
        try:
            if value:control.execute("pc_on",{})
            else:control.execute("shutdown",control.validate("shutdown",{"confirm":True}))
        except Exception:fail("DEVICE_UNREACHABLE","Agent yoki alohida PC rozetkasi mavjud emas")
        return
    if did!=MEDIA_ID:fail("DEVICE_NOT_FOUND","Qurilma topilmadi")
    if (ctype,instance)==("devices.capabilities.on_off","on"):
        boolean();media("play" if value else "pause");return
    if (ctype,instance)==("devices.capabilities.toggle","pause"):
        boolean();media("pause" if value else "play");return
    if (ctype,instance)==("devices.capabilities.toggle","mute"):
        boolean();media("mute",value=value);return
    if (ctype,instance)==("devices.capabilities.range","volume"):
        if type(value) not in (int,float) or not math.isfinite(value):fail("INVALID_VALUE","Ovoz qiymati noto'g'ri")
        if relative:
            if value==0:return
            media("volume_up" if value>0 else "volume_down",count=5 if abs(value)==1 else max(1,min(100,round(abs(value)))))
        else:
            if not 0<=value<=100:fail("INVALID_VALUE","Ovoz 0–100")
            media("volume_set",percent=round(value))
        return
    if (ctype,instance)==("devices.capabilities.range","channel"):
        # Yandex native relative channel control is used for next/previous media track only.
        if relative is not True or type(value) not in (int,float) or not math.isfinite(value) or value==0:
            fail("INVALID_VALUE","Faqat keyingi yoki oldingi trek")
        media("next" if value>0 else "previous");return
    fail("INVALID_ACTION","Qo'llab-quvvatlanmagan buyruq")

@app.route("/v1.0/user/devices/action",methods=["POST"])
def device_action():
    ok,_=check_access_token()
    if not ok:return yandex_unauthorized()
    body=request.get_json(silent=True) or {}
    output=[]
    for device in body.get("payload",{}).get("devices",[]):
        did=device.get("id")
        if did not in {DEVICE_ID,MEDIA_ID}:
            output.append({"id":did,"action_result":{"status":"ERROR","error_code":"DEVICE_NOT_FOUND"}})
            continue
        caps=[]
        for cap in device.get("capabilities",[]):
            ctype=cap.get("type")
            state=cap.get("state") or {}
            try:
                dispatch_device_action(did,ctype,state)
                result={"status":"DONE"}
            except YandexActionError as e:
                result={"status":"ERROR","error_code":e.code,"error_message":e.message}
            except Exception:
                result={"status":"ERROR","error_code":"DEVICE_UNREACHABLE"}
            caps.append({"type":ctype,"state":{"instance":state.get("instance"),"action_result":result}})
        output.append({"id":did,"capabilities":caps})
    return jsonify(request_id=request_id(),payload={"devices":output})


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
