"""PC Control v2: isolated, opt-in cloud API. Never executes arbitrary commands."""
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import threading
from contextlib import contextmanager
from urllib.parse import parse_qsl, quote
import requests
from flask import Blueprint, jsonify, request, send_from_directory

def telegram_user(raw, token, allowed, now=None):
    if not raw or not token or len(raw)>16384:
        return None
    try:
        pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True)
        data = dict(pairs)
        if len(data)!=len(pairs):
            return None
        supplied = data.pop("hash")
        check = "\n".join(k+"="+data[k] for k in sorted(data))
        key = hmac.new(b"WebAppData", token.encode(), hashlib.sha256).digest()
        expected = hmac.new(key, check.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(supplied, expected):
            return None
        now = time.time() if now is None else now
        age = now - int(data["auth_date"])
        uid = str(json.loads(data["user"])["id"])
        return uid if -30 <= age <= 900 and uid in allowed else None
    except (KeyError, ValueError, TypeError, OverflowError):
        return None

class Plug:
    def __init__(self, token, shared, dedicated):
        self.token, self.shared, self.dedicated = token, shared, dedicated
        self.lock = threading.Lock()
    def call(self, method, path, body=None):
        if not self.token:
            raise ValueError("Yandex IoT token sozlanmagan")
        r = requests.request(method, "https://api.iot.yandex.net/v1.0/"+path,
                             headers={"Authorization":"Bearer "+self.token}, json=body, timeout=8)
        r.raise_for_status()
        data=r.json()
        if data.get("status") != "ok":
            raise RuntimeError("Yandex API xatosi")
        return data
    def state(self, device):
        if not device: raise ValueError("Rozetka ID sozlanmagan")
        data=self.call("GET","devices/"+quote(device,safe=""))
        for cap in data.get("capabilities",[]):
            if cap.get("type")=="devices.capabilities.on_off":
                state=cap.get("state",{})
                if type(state.get("value")) is bool: return state["value"]
        raise RuntimeError("Rozetka holati noma'lum")
    def set(self, device, value):
        if not device: raise ValueError("Rozetka ID sozlanmagan")
        data=self.call("POST","devices/actions",{"devices":[{"id":device,"actions":[{"type":"devices.capabilities.on_off","state":{"instance":"on","value":value}}]}]})
        results=data.get("devices",[])
        if not any(d.get("id")==device and any(c.get("state",{}).get("action_result",{}).get("status")=="DONE" for c in d.get("capabilities",[])) for d in results):
            raise RuntimeError("Rozetka buyrug'i tasdiqlanmadi")
    def wake(self, online, permit_cycle=False):
        if online(): return "already_online"
        # No inferred or fallback shared-plug control.
        if not self.dedicated or self.dedicated==self.shared:
            raise ValueError("Noutbuk uchun alohida rozetka sozlanmagan")
        with self.lock:
            if online(): return "already_online"
            if self.state(self.dedicated):
                if not permit_cycle:
                    raise ValueError("Rozetka yoqilgan; qayta ulashga alohida ruxsat kerak")
                self.set(self.dedicated,False)
                try: time.sleep(30)
                finally: self.set(self.dedicated,True)
            else: self.set(self.dedicated,True)
        return "power_requested"

class Control:
    def __init__(self, path):
        self.path=path
        self.lock=threading.RLock()
        self.telemetry={}
        self.last_seen=0
        self.boot_id=""
        self.plug=Plug(os.getenv("YANDEX_IOT_TOKEN",""),os.getenv("SHARED_PLUG_ID",""),os.getenv("PC_WAKE_PLUG_ID",""))
        self.allowed={x.strip() for x in os.getenv("TELEGRAM_ALLOWED_IDS","").split(",") if x.strip()}
        self.bot_token=os.getenv("TELEGRAM_BOT_TOKEN","")
        self.agent_token=os.getenv("AGENT_SECRET","")
        with self.db() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, action TEXT NOT NULL, payload TEXT NOT NULL, due REAL NOT NULL, state TEXT NOT NULL, note TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS commands(id TEXT PRIMARY KEY, action TEXT NOT NULL, payload TEXT NOT NULL, expires REAL NOT NULL, state TEXT NOT NULL, boot_id TEXT NOT NULL, created REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS updates(id INTEGER PRIMARY KEY, seen REAL NOT NULL);""")
            # Never repeat a potentially executed physical action after a crash.
            db.execute("UPDATE jobs SET state='uncertain', note='server restarted during execution' WHERE state='running'")
            db.execute("UPDATE commands SET state='uncertain' WHERE state='sent'")
    @contextmanager
    def db(self):
        with self.lock:
            db=sqlite3.connect(self.path,timeout=10)
            db.row_factory=sqlite3.Row
            try:
                with db: yield db
            finally: db.close()
    def online(self):
        return time.time()-self.last_seen < 30 and bool(self.boot_id)
    def status(self):
        return {"online":self.online(),"last_seen":self.last_seen or None,
                "telemetry":self.telemetry if self.online() else {},
                "shared_plug_configured":bool(self.plug.token and self.plug.shared),
                "wake_configured":bool(self.plug.token and self.plug.dedicated and self.plug.dedicated!=self.plug.shared)}
    def validate(self, action, data):
        if not isinstance(data,dict): raise ValueError("Noto'g'ri parametr")
        if action in {"shutdown","restart","sleep","hibernate","play_pause","next","previous","stop","mute","unmute","analyze"}:
            if action in {"shutdown","restart","sleep","hibernate"} and data.get("confirm") is not True:
                raise ValueError("Tasdiqlash zarur")
            return {}
        if action=="volume_set":
            val=data.get("percent")
            if type(val) is not int or not 0<=val<=100: raise ValueError("Ovoz 0–100")
            return {"percent":val}
        if action in {"plug_on","plug_off"}:
            if data.get("confirm") is not True: raise ValueError("Umumiy rozetka boshqa qurilmalarga ham ta'sir qiladi; tasdiqlang")
            return {"confirm":True}
        if action=="pc_on":
            return {"permit_cycle":data.get("permit_cycle") is True}
        raise ValueError("Noma'lum buyruq")
    def execute(self, action, data):
        # Only validated, enumerated operations reach local agent.
        if action=="pc_on": return self.plug.wake(self.online,data.get("permit_cycle",False))
        if action in {"plug_on","plug_off"}:
            if not self.plug.shared: raise ValueError("Umumiy rozetka sozlanmagan")
            with self.plug.lock: self.plug.set(self.plug.shared,action=="plug_on")
            return "power_requested"
        if not self.online(): raise ValueError("Agent offline; buyruq navbatga qo'yilmadi")
        with self.db() as db:
            db.execute("INSERT INTO commands VALUES(?,?,?,?,?,?,?)",(secrets.token_hex(16),action,json.dumps(data),time.time()+25,"queued",self.boot_id,time.time()))
        return "queued"
    def schedule(self,action,data,due):
        if action not in {"pc_on","shutdown","plug_on","plug_off"}: raise ValueError("Bu amal rejalashtirilmaydi")
        payload=self.validate(action,data)
        if type(due) not in (int,float) or not time.time()+5<=due<=time.time()+366*86400: raise ValueError("Vaqt noto'g'ri")
        if action=="pc_on" and not self.status()["wake_configured"]: raise ValueError("Alohida rozetka sozlanmagan")
        if action.startswith("plug_") and not self.status()["shared_plug_configured"]: raise ValueError("Umumiy rozetka sozlanmagan")
        jid=secrets.token_hex(12)
        with self.db() as db:
            db.execute("INSERT INTO jobs(id,action,payload,due,state) VALUES(?,?,?,?,?)",(jid,action,json.dumps(payload),due,"pending"))
        return jid
    def tick(self):
        now=time.time()
        with self.db() as db:
            db.execute("UPDATE jobs SET state='missed',note='execution window expired' WHERE state='pending' AND due<?",(now-60,))
            row=db.execute("SELECT * FROM jobs WHERE state='pending' AND due<=? ORDER BY due LIMIT 1",(now,)).fetchone()
            if not row:return
            if not db.execute("UPDATE jobs SET state='running' WHERE id=? AND state='pending'",(row["id"],)).rowcount:return
        try:
            result=self.execute(row["action"],json.loads(row["payload"]))
            state,note="dispatched",result
        except Exception:
            state,note="failed","Buyruq bajarilmadi yoki tasdiqlanmadi"
        with self.db() as db:db.execute("UPDATE jobs SET state=?,note=? WHERE id=?",(state,note,row["id"]))
    def worker(self):
        while True:
            try:self.tick()
            except Exception:pass
            time.sleep(2)

def register(app):
    # Keep legacy Alisa deployment behavior until new setup is complete.
    if os.getenv("PC_CONTROL_ENABLED")!="1": return
    path=os.getenv("PC_CONTROL_DB")
    if not path: raise RuntimeError("PC_CONTROL_DB required; use a persistent Railway volume")
    c=Control(path)
    bp=Blueprint("pc_control",__name__,url_prefix="/pc")
    def user():
        return telegram_user(request.headers.get("X-Telegram-Init-Data",""),c.bot_token,c.allowed)
    def agent():
        return bool(c.agent_token) and secrets.compare_digest(request.headers.get("X-Agent-Token",""),c.agent_token)
    def error(message,code=400): return jsonify(ok=False,error=message),code
    @bp.after_request
    def headers(response):
        response.headers["Cache-Control"]="no-store"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["Referrer-Policy"]="no-referrer"
        return response
    @bp.get("/")
    def ui():
        return send_from_directory(os.path.join(os.path.dirname(__file__),"pc_web"),"index.html")
    @bp.get("/status")
    def status():
        if not user():return error("Ruxsat yo'q",401)
        with c.db() as db:
            jobs=[dict(x) for x in db.execute("SELECT id,action,due,state,note FROM jobs ORDER BY due DESC LIMIT 50")]
            commands=[dict(x) for x in db.execute("SELECT id,action,state,created FROM commands ORDER BY created DESC LIMIT 10")]
        return jsonify(ok=True,**c.status(),jobs=jobs,commands=commands)
    @bp.post("/action")
    def action():
        if not user():return error("Ruxsat yo'q",401)
        body=request.get_json(silent=True)
        if not isinstance(body,dict):return error("Noto'g'ri JSON")
        try:return jsonify(ok=True,result=c.execute(body.get("action"),c.validate(body.get("action"),body.get("data",{}))))
        except ValueError as e:return error(str(e))
        except Exception:return error("Buyruq tasdiqlanmadi",502)
    @bp.post("/schedule")
    def schedule():
        if not user():return error("Ruxsat yo'q",401)
        body=request.get_json(silent=True)
        if not isinstance(body,dict):return error("Noto'g'ri JSON")
        try:return jsonify(ok=True,id=c.schedule(body.get("action"),body.get("data",{}),body.get("due")))
        except ValueError as e:return error(str(e))
    @bp.post("/schedule/<jid>/cancel")
    def cancel(jid):
        if not user():return error("Ruxsat yo'q",401)
        with c.db() as db:
            updated=db.execute("UPDATE jobs SET state='cancelled' WHERE id=? AND state='pending'",(jid,)).rowcount
        return jsonify(ok=True) if updated else error("Faol jadval topilmadi",409)
    @bp.post("/agent/poll")
    def poll():
        if not agent():return error("Ruxsat yo'q",401)
        if request.content_length is None or request.content_length>65536:return error("Payload too large",413)
        body=request.get_json(silent=True)
        if not isinstance(body,dict) or not isinstance(body.get("boot_id"),str) or not 1<=len(body["boot_id"])<=100 or not isinstance(body.get("telemetry"),dict):return error("Noto'g'ri ma'lumot")
        with c.db() as db:
            c.boot_id=body["boot_id"];c.last_seen=time.time();c.telemetry=body["telemetry"]
            db.execute("UPDATE commands SET state='expired' WHERE state='queued' AND (expires<? OR boot_id!=?)",(time.time(),c.boot_id))
            ack=body.get("ack")
            if isinstance(ack,dict) and isinstance(ack.get("id"),str) and ack.get("state") in {"submitted","failed","completed"}:
                db.execute("UPDATE commands SET state=? WHERE id=? AND state='sent' AND boot_id=?",(ack["state"],ack["id"],c.boot_id))
            row=db.execute("SELECT * FROM commands WHERE state='queued' AND boot_id=? ORDER BY created LIMIT 1",(c.boot_id,)).fetchone()
            if row:db.execute("UPDATE commands SET state='sent' WHERE id=?",(row["id"],))
        return jsonify(ok=True,command={"id":row["id"],"action":row["action"],"data":json.loads(row["payload"]),"expires":row["expires"]} if row else None)
    @bp.post("/telegram")
    def telegram():
        token=os.getenv("TELEGRAM_WEBHOOK_SECRET","")
        if not token or not secrets.compare_digest(request.headers.get("X-Telegram-Bot-Api-Secret-Token",""),token):return error("Ruxsat yo'q",401)
        body=request.get_json(silent=True) or {}
        msg=body.get("message",{})
        uid=str(msg.get("from",{}).get("id",""))
        chat=msg.get("chat",{})
        if uid not in c.allowed or chat.get("type")!="private" or str(chat.get("id"))!=uid:return jsonify(ok=True)
        update_id=body.get("update_id")
        if type(update_id) is not int:return jsonify(ok=True)
        with c.db() as db:
            if not db.execute("INSERT OR IGNORE INTO updates VALUES(?,?)",(update_id,time.time())).rowcount:return jsonify(ok=True)
            db.execute("DELETE FROM updates WHERE seen<?",(time.time()-7*86400,))
        cmd=msg.get("text","").strip()
        txt="PC Control: "+("ONLINE" if c.online() else "OFFLINE / noma'lum")
        url=os.getenv("PC_PUBLIC_URL","").rstrip("/")+"/pc/"
        out={"chat_id":chat["id"],"text":txt}
        if url.startswith("https://"):
            out["reply_markup"]={"inline_keyboard":[[{"text":"Boshqaruv paneli","web_app":{"url":url}}]]}
        if cmd.startswith(("/start","/status","/panel")) and c.bot_token:
            try:requests.post("https://api.telegram.org/bot"+c.bot_token+"/sendMessage",json=out,timeout=8).raise_for_status()
            except requests.RequestException:pass
        return jsonify(ok=True)
    app.register_blueprint(bp)
    threading.Thread(target=c.worker,daemon=True,name="pc-scheduler").start()
