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
import logging
log=logging.getLogger(__name__)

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
    except (KeyError, ValueError, TypeError, OverflowError, UnicodeError):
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
        if str(data.get("status","")).lower() != "ok":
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
                raise ValueError("Noutbuk rozetkasi allaqachon yoqilgan; avtomatik elektr uzilmaydi")
            self.set(self.dedicated,True)
        return "power_requested"

class Control:
    def __init__(self, path):
        self.path=path
        self.lock=threading.RLock()
        self.signal=threading.Condition()
        self.generation=0
        self.last_activity=0
        self.protocol=2
        self.sample_seen=0
        self.connection_state=None
        self.connection_changed=0
        self.legacy_take=lambda:None
        self.telemetry={}
        self.last_alert={}
        self.high_since={}
        self.last_alert_check=0
        self.integration_status={"telegram":"not_checked","yandex":"not_checked"}
        self.last_seen=0
        self.boot_id=""
        self.plug=Plug((os.getenv("SMART_HOME_API","") or os.getenv("YANDEX_IOT_TOKEN","")),os.getenv("SHARED_PLUG_ID",""),os.getenv("PC_WAKE_PLUG_ID",""))
        self.allowed={x.strip() for x in (os.getenv("ADMIN_ID","") or os.getenv("TELEGRAM_ALLOWED_IDS","")).split(",") if x.strip()}
        self.bot_token=os.getenv("BOT_TOKEN","") or os.getenv("TELEGRAM_BOT_TOKEN","")
        self.agent_token=os.getenv("AGENT_SECRET","")
        with self.db() as db:
            db.executescript("""CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, action TEXT NOT NULL, payload TEXT NOT NULL, due REAL NOT NULL, state TEXT NOT NULL, note TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS commands(id TEXT PRIMARY KEY, action TEXT NOT NULL, payload TEXT NOT NULL, expires REAL NOT NULL, state TEXT NOT NULL, boot_id TEXT NOT NULL, created REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS updates(id INTEGER PRIMARY KEY, seen REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);""")
            # Never repeat a potentially executed physical action after a crash.
            db.execute("UPDATE jobs SET state='uncertain', note='server restarted during execution' WHERE state='running'")
            db.execute("UPDATE commands SET state='uncertain' WHERE state='sent'")
            row=db.execute("SELECT value FROM settings WHERE key='connection_mode'").fetchone()
            self.mode=row[0] if row and row[0] in {"auto","active","eco","standby"} else "auto"
    @contextmanager
    def db(self):
        with self.lock:
            db=sqlite3.connect(self.path,timeout=10)
            db.row_factory=sqlite3.Row
            try:
                with db: yield db
            finally: db.close()
    def wake_poll(self):
        with self.signal:
            self.generation+=1
            self.signal.notify_all()
    def effective_mode(self):
        if self.mode!="auto":return self.mode
        age=time.time()-self.last_activity
        return "active" if age<300 else "eco" if age<900 else "standby"
    def touch(self):
        before=self.effective_mode()
        self.last_activity=time.time()
        if before!=self.effective_mode():self.wake_poll()
    def set_mode(self,mode):
        if not isinstance(mode,str) or mode not in {"auto","active","eco","standby"}:raise ValueError("Noto'g'ri rejim")
        with self.db() as db:
            db.execute("INSERT INTO settings VALUES('connection_mode',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(mode,))
            self.mode=mode
        self.touch()
        self.wake_poll()
    def online(self):
        return time.time()-self.last_seen < (75 if self.protocol==3 else 30) and bool(self.boot_id)
    def status(self):
        return {"online":self.online(),"last_seen":self.last_seen or None,"sample_seen":self.sample_seen or None,"mode":self.mode,"effective_mode":self.effective_mode(),"agent_protocol":self.protocol,
                "telemetry":self.telemetry if self.online() else {},
                "shared_plug_configured":bool(self.plug.token and self.plug.shared),
                "wake_configured":bool(self.plug.token and self.plug.dedicated and self.plug.dedicated!=self.plug.shared)}
    def validate(self, action, data):
        if not isinstance(data,dict): raise ValueError("Noto'g'ri parametr")
        if not isinstance(action,str): raise ValueError("Invalid action")
        if action in {"shutdown","restart","sleep","hibernate","play_pause","next","previous","stop","mute","unmute","analyze","cancel_shutdown"}:
            if action in {"shutdown","restart","sleep","hibernate"} and data.get("confirm") is not True:
                raise ValueError("Tasdiqlash zarur")
            return {}
        if action in {"play","pause"}:
            return {}
        if action in {"volume_up","volume_down"}:
            val=data.get("count",5)
            if type(val) is not int or not 1<=val<=100:raise ValueError("Ovoz qadami 1–100")
            return {"count":val}
        if action=="volume_set":
            val=data.get("percent")
            if type(val) is not int or not 0<=val<=100: raise ValueError("Ovoz 0–100")
            return {"percent":val}
        if action in {"plug_on","plug_off"}:
            if data.get("confirm") is not True: raise ValueError("Umumiy rozetka boshqa qurilmalarga ham ta'sir qiladi; tasdiqlang")
            return {"confirm":True}
        if action=="pc_on":
            return {"permit_cycle":False}  # offline is not proof of shutdown
        raise ValueError("Noma'lum buyruq")
    def execute(self, action, data):
        # Only validated, enumerated operations reach local agent.
        if action=="pc_on": return self.plug.wake(self.online,data.get("permit_cycle",False))
        if action in {"plug_on","plug_off"}:
            if not self.plug.shared: raise ValueError("Umumiy rozetka sozlanmagan")
            if data.get("confirm") is not True: raise ValueError("Tasdiqlash zarur")
            with self.plug.lock:
                target=action=="plug_on"
                self.plug.set(self.plug.shared,target)
                try:
                    if self.plug.state(self.plug.shared)==target:return "power_confirmed"
                except Exception:pass
            return "power_requested"
        if not self.online(): raise ValueError("Agent offline; buyruq navbatga qo'yilmadi")
        if action in {"play","pause"} and self.telemetry.get("agent_version")!="3.1":
            raise ValueError("Alohida Play/Pause uchun Agent v3.1 kerak")
        self.touch()
        with self.db() as db:
            db.execute("INSERT INTO commands VALUES(?,?,?,?,?,?,?)",(secrets.token_hex(16),action,json.dumps(data),time.time()+25,"queued",self.boot_id,time.time()))
        self.wake_poll()
        return "queued"
    def schedule(self,action,data,due,repeat="once"):
        if not isinstance(action,str) or action not in {"pc_on","shutdown","plug_on","plug_off"}: raise ValueError("Bu amal rejalashtirilmaydi")
        payload=self.validate(action,data)
        if repeat not in ("once","daily","weekdays","weekly"): raise ValueError("Takrorlash noto'g'ri")
        payload["_repeat"]=repeat
        if type(due) not in (int,float) or not time.time()+5<=due<=time.time()+366*86400: raise ValueError("Vaqt noto'g'ri")
        if action=="pc_on" and not self.status()["wake_configured"]: raise ValueError("Alohida rozetka sozlanmagan")
        if action.startswith("plug_") and not self.status()["shared_plug_configured"]: raise ValueError("Umumiy rozetka sozlanmagan")
        jid=secrets.token_hex(12)
        if repeat=="weekdays":
            from datetime import datetime, timezone, timedelta
            while datetime.fromtimestamp(due, timezone(timedelta(hours=5))).weekday()>=5:due+=86400
        with self.db() as db:
            if db.execute("SELECT COUNT(*) FROM jobs WHERE state='pending'").fetchone()[0]>=100:
                raise ValueError("Faol jadval limiti: 100")
            if db.execute("SELECT 1 FROM jobs WHERE state='pending' AND action=? AND ABS(due-?)<2",(action,due)).fetchone():
                raise ValueError("Bu vaqt uchun jadval mavjud")
            db.execute("INSERT INTO jobs(id,action,payload,due,state) VALUES(?,?,?,?,?)",(jid,action,json.dumps(payload),due,"pending"))
        return jid
    def quick_timer(self):
        with self.db() as db:
            row=db.execute("SELECT id,due,payload FROM jobs WHERE action='shutdown' AND state='pending' AND due>? AND json_extract(payload,'$._quick_timer')=1 ORDER BY due LIMIT 1",(time.time(),)).fetchone()
            if not row:return None
            p=json.loads(row["payload"])
            return {"id":row["id"],"due":row["due"],"minutes":p.get("_minutes"),"source":p.get("_source","mini_app")}
    def set_quick_timer(self,minutes,source="mini_app"):
        if type(minutes) is not int or not 0<=minutes<=1440:raise ValueError("Daqiqa 0–1440 bo'lishi kerak")
        if source not in {"yandex","mini_app","telegram"}:raise ValueError("Noto'g'ri manba")
        now=time.time()
        with self.db() as db:
            # Replace only the shared quick timer; other schedules remain untouched.
            if db.execute("SELECT 1 FROM jobs WHERE state='running' AND json_extract(payload,'$._quick_timer')=1").fetchone():
                raise ValueError("Taymer bajarilmoqda; o'chirishni bekor qilish tugmasidan foydalaning")
            db.execute("UPDATE jobs SET state='cancelled',note=? WHERE action='shutdown' AND state='pending' AND json_extract(payload,'$._quick_timer')=1",("cancelled by "+source,))
            if minutes==0:return None
            if db.execute("SELECT COUNT(*) FROM jobs WHERE state='pending'").fetchone()[0]>=100:raise ValueError("Faol jadval limiti: 100")
            jid=secrets.token_hex(12)
            payload={"_quick_timer":True,"_minutes":minutes,"_source":source,"_repeat":"once"}
            db.execute("INSERT INTO jobs(id,action,payload,due,state) VALUES(?,?,?,?,?)",(jid,"shutdown",json.dumps(payload),now+minutes*60,"pending"))
            return {"id":jid,"due":now+minutes*60,"minutes":minutes,"source":source}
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
        with self.db() as db:
            db.execute("UPDATE jobs SET state=?,note=? WHERE id=?",(state,note,row["id"]))
            payload=json.loads(row["payload"])
            repeat=payload.get("_repeat","once")
            if repeat!="once" and state=="dispatched":
                from datetime import datetime, timezone, timedelta
                due=row["due"]+(604800 if repeat=="weekly" else 86400)
                if repeat=="weekdays":
                    while datetime.fromtimestamp(due, timezone(timedelta(hours=5))).weekday()>=5: due+=86400
                if due>time.time():
                    db.execute("INSERT INTO jobs(id,action,payload,due,state) VALUES(?,?,?,?,?)",(secrets.token_hex(12),row["action"],row["payload"],due,"pending"))
    def notify(self, text):
        if not self.bot_token or os.getenv("PC_ALERTS_ENABLED","1")!="1": return
        for uid in self.allowed:
            if not uid.isdecimal():continue
            try:
                r=requests.post("https://api.telegram.org/bot"+self.bot_token+"/sendMessage",json={"chat_id":int(uid),"text":text},timeout=5)
                if not r.ok:log.warning("Telegram alert HTTP %s",r.status_code)
            except requests.RequestException:log.warning("Telegram alert request failed")
    def alerts(self):
        now=time.time()
        if now-self.last_alert_check<30:return
        self.last_alert_check=now
        if self.boot_id:
            connected=self.online()
            if self.connection_state is None:self.connection_state=connected
            elif connected!=self.connection_state:
                if not self.connection_changed:self.connection_changed=now
                if now-self.connection_changed>=120:
                    self.connection_state=connected
                    self.connection_changed=0
                    self.notify("PC Control: Agent bilan aloqa tiklandi." if connected else "PC Control: Agent offline. Internet, elektr yoki PC holati noma'lum.")
            else:self.connection_changed=0
        if not self.online():
            self.high_since.clear()
            return
        if now-self.sample_seen>120:return
        t=self.telemetry
        cpu=t.get("cpu");ram=t.get("ram");temp=t.get("temperature")
        battery=t.get("battery") or {}
        def num(x):return type(x) in (int,float)
        disks=t.get("disks") or []
        low=[str(d.get("drive","Disk")) for d in disks if isinstance(d,dict) and num(d.get("total_gb")) and num(d.get("free_gb")) and d["total_gb"]>0 and d["free_gb"]/d["total_gb"]<0.1]
        checks=[
            ("RAM",num(ram) and ram>=90,300,"RAM 90% dan yuqori. Processlarni tekshiring."),
            ("CPU",num(cpu) and cpu>=95,300,"CPU 95% dan yuqori. Processlarni tekshiring."),
            ("temperature",num(temp) and temp>=90,60,"CPU harorati 90°C yoki yuqori."),
            ("disk",bool(low),60,"Diskda joy kam: "+", ".join(low)),
            ("battery",isinstance(battery,dict) and num(battery.get("percent")) and battery["percent"]<20 and battery.get("plugged") is False,60,"Batareya 20% dan past.")
        ]
        for key,active,delay,message in checks:
            if not active:self.high_since.pop(key,None);continue
            since=self.high_since.setdefault(key,now)
            if now-since>=delay and now-self.last_alert.get(key,0)>3600:
                self.last_alert[key]=now
                self.notify("PC Control: "+message+" Hech qanday dastur avtomatik yopilmadi.")
    def worker(self):
        while True:
            try:self.tick();self.alerts()
            except Exception:log.warning("PC scheduler iteration failed")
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
    @bp.get("/ready")
    def ready():
        return jsonify(ok=True)
    @bp.get("/status")
    def status():
        if not user():return error("Ruxsat yo'q",401)
        c.touch()
        with c.db() as db:
            db.execute("UPDATE commands SET state='expired' WHERE state='queued' AND expires<?",(time.time(),))
            db.execute("UPDATE commands SET state='uncertain' WHERE state='sent' AND created<?",(time.time()-120,))
            db.execute("DELETE FROM commands WHERE created<?",(time.time()-30*86400,))
            jobs=[]
            for row in db.execute("SELECT id,action,due,state,note,payload FROM jobs ORDER BY CASE WHEN state='pending' THEN 0 ELSE 1 END, CASE WHEN state='pending' THEN due ELSE -due END LIMIT 100"):
                item=dict(row)
                payload=json.loads(item.pop("payload"))
                item["repeat"]=payload.get("_repeat","once")
                item["source"]=payload.get("_source","mini_app")
                item["quick_timer"]=bool(payload.get("_quick_timer"))
                jobs.append(item)
            commands=[]
            for row in db.execute("SELECT id,action,state,created,payload FROM commands ORDER BY created DESC LIMIT 10"):
                item=dict(row)
                item["source"]=json.loads(item.pop("payload")).get("_source","pc_control")
                commands.append(item)
        return jsonify(ok=True,**c.status(),jobs=jobs,commands=commands,quick_timer=c.quick_timer(),integrations=c.integration_status)
    @bp.post("/quick-timer")
    def quick_timer():
        if not user():return error("Ruxsat yo'q",401)
        body=request.get_json(silent=True)
        if not isinstance(body,dict):return error("Noto'g'ri JSON")
        try:return jsonify(ok=True,quick_timer=c.set_quick_timer(body.get("minutes"),"mini_app"))
        except ValueError as e:return error(str(e))
    @bp.post("/connection")
    def connection():
        if not user():return error("Ruxsat yo'q",401)
        body=request.get_json(silent=True)
        if not isinstance(body,dict):return error("Noto'g'ri JSON")
        try:c.set_mode(body.get("mode"))
        except ValueError as e:return error(str(e))
        return jsonify(ok=True,mode=c.mode,effective_mode=c.effective_mode())
    @bp.post("/action")
    def action():
        if not user():return error("Ruxsat yo'q",401)
        body=request.get_json(silent=True)
        if not isinstance(body,dict):return error("Noto'g'ri JSON")
        try:return jsonify(ok=True,result=c.execute(body.get("action"),c.validate(body.get("action"),body.get("data",{}))))
        except ValueError as e:return error(str(e))
        except Exception:return error("Buyruq tasdiqlanmadi",502)
    @bp.get("/devices")
    def devices():
        if not user():return error("Ruxsat yo'q",401)
        try:
            result=c.plug.call("GET","user/info")
            return jsonify(ok=True,devices=[{"id":d.get("id"),"name":d.get("name"),"type":d.get("type")} for d in result.get("devices",[])])
        except Exception:return error("Yandex token yoki ruxsatlarni tekshiring",502)
    @bp.get("/plug")
    def plug_status():
        if not user():return error("Ruxsat yo'q",401)
        try:return jsonify(ok=True,on=c.plug.state(c.plug.shared))
        except Exception:return error("Rozetka holati olinmadi",502)
    @bp.post("/schedule")
    def schedule():
        if not user():return error("Ruxsat yo'q",401)
        body=request.get_json(silent=True)
        if not isinstance(body,dict):return error("Noto'g'ri JSON")
        try:return jsonify(ok=True,id=c.schedule(body.get("action"),body.get("data",{}),body.get("due"),body.get("repeat","once")))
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
        protocol=3 if body.get("protocol")==3 else 2
        boot=body["boot_id"]
        with c.db() as db:
            if c.boot_id!=boot:
                c.telemetry={}
                c.sample_seen=0
            c.boot_id=boot;c.last_seen=time.time();c.protocol=protocol
            if body["telemetry"]:
                c.telemetry=body["telemetry"]
                c.sample_seen=time.time()
            db.execute("UPDATE commands SET state='expired' WHERE state='queued' AND (expires<? OR boot_id!=?)",(time.time(),boot))
            ack=body.get("ack")
            if isinstance(ack,dict) and isinstance(ack.get("id"),str) and isinstance(ack.get("state"),str) and ack.get("state") in {"submitted","failed","completed"}:
                row=db.execute("SELECT action FROM commands WHERE id=? AND state='sent' AND boot_id=?",(ack["id"],boot)).fetchone()
                if row:
                    db.execute("UPDATE commands SET state=? WHERE id=?",(ack["state"],ack["id"]))
                    print("Agent ACK:",row["action"],ack["state"],flush=True)
        def take():
            with c.db() as db:
                if c.boot_id!=boot:return None
                db.execute("UPDATE commands SET state='expired' WHERE state='queued' AND expires<?",(time.time(),))
                row=db.execute("SELECT * FROM commands WHERE state='queued' AND boot_id=? ORDER BY created LIMIT 1",(boot,)).fetchone()
                if row:
                    db.execute("UPDATE commands SET state='sent' WHERE id=?",(row["id"],))
                    return {"id":row["id"],"action":row["action"],"data":json.loads(row["payload"]),"expires":row["expires"]}
            if protocol==3:
                legacy=c.legacy_take()
                if legacy:
                    return {"action":legacy["command"],"data":legacy,"expires":legacy["created_at"]+30}
            return None
        mode=c.effective_mode()
        with c.signal:gen=c.generation
        command=take()
        if protocol==3 and command is None:
            maximum=2 if mode=="active" else 25
            wanted=body.get("wait_seconds",maximum)
            if type(wanted) not in (int,float) or not 0.2<=wanted<=25:wanted=maximum
            with c.signal:
                if gen==c.generation:
                    c.signal.wait_for(lambda:c.generation!=gen,timeout=min(maximum,wanted))
            command=take()
        if protocol==3 and c.boot_id==boot:c.last_seen=time.time()
        new_mode=c.effective_mode()
        return jsonify(ok=True,command=command,protocol=protocol,effective_mode=new_mode,sample_now=(new_mode!=mode or c.sample_seen==0))
    @bp.post("/telegram")
    def telegram():
        token=os.getenv("TELEGRAM_WEBHOOK_SECRET","")
        if not token or not secrets.compare_digest(request.headers.get("X-Telegram-Bot-Api-Secret-Token",""),token):return error("Ruxsat yo'q",401)
        body=request.get_json(silent=True) or {}
        if not isinstance(body,dict):return error("Invalid payload")
        msg=body.get("message",{})
        if not isinstance(msg,dict):return error("Invalid payload")
        uid=str(msg.get("from",{}).get("id",""))
        chat=msg.get("chat",{})
        if uid not in c.allowed or chat.get("type")!="private" or str(chat.get("id"))!=uid:return jsonify(ok=True)
        update_id=body.get("update_id")
        if type(update_id) is not int:return jsonify(ok=True)
        with c.db() as db:
            if not db.execute("INSERT OR IGNORE INTO updates VALUES(?,?)",(update_id,time.time())).rowcount:return jsonify(ok=True)
            db.execute("DELETE FROM updates WHERE seen<?",(time.time()-7*86400,))
        cmd=msg.get("text","")
        if not isinstance(cmd,str):return jsonify(ok=True)
        cmd=cmd.strip()
        txt="PC Control: "+("ONLINE" if c.online() else "OFFLINE / noma'lum")
        parts=cmd.split()
        op=parts[0].split("@")[0] if parts else ""
        if op in ("/status","/start","/panel","/media"):c.touch()
        if op=="/status" and c.online():
            t=c.telemetry
            txt+="\nCPU: "+str(t.get("cpu","—"))+"%\nRAM: "+str(t.get("ram","—"))+"%"
        actions={"/off":"shutdown","/restart":"restart","/on":"pc_on","/play":"play","/pause":"pause","/toggle":"play_pause","/stop":"stop","/volup":"volume_up","/voldown":"volume_down","/next":"next","/prev":"previous","/mute":"mute","/unmute":"unmute","/cancel":"cancel_shutdown"}
        modes={"/ulash":"active","/uzish":"standby","/eco":"eco","/auto":"auto"}
        if op=="/media":
            t=c.telemetry if c.online() else {}
            m=t.get("media") or {}
            txt="Media: "+str(m.get("status","noma'lum"))+"\n"+str(m.get("title") or "—")+"\n"+str(m.get("artist") or "")+"\nOvoz: "+str(t.get("volume") if t.get("volume") is not None else "—")+"%"
        elif op in modes:
            c.set_mode(modes[op]);txt="Ulanish rejimi: "+c.mode.upper()+". Alisa va taymerlar faol."
        elif op in actions or op=="/volume":
            try:
                action=actions.get(op,"volume_set")
                data={"confirm":True}
                if op in ("/off","/restart") and parts[1:]!=["yes"]:
                    raise ValueError("Tasdiqlash: "+op+" yes")
                if op=="/volume": data={"percent":int(parts[1])}
                if op in ("/volup","/voldown"):data={"count":int(parts[1]) if len(parts)>1 else 5}
                txt=c.execute(action,c.validate(action,data))
            except (ValueError,IndexError) as exc:txt=str(exc)
            except Exception:txt="Buyruq bajarilmadi"
        elif op in ("/start","/help"):
            txt+="\n/status /on /off yes /restart yes /cancel /play /pause /toggle /stop /next /prev /mute /unmute /volume 50 /volup /voldown /media\n/ulash /uzish /eco /auto\nRozetka va taymerlar Mini App ichida."
        url=os.getenv("PC_PUBLIC_URL","").rstrip("/")+"/pc/"
        out={"chat_id":chat["id"],"text":txt}
        if url.startswith("https://"):
            out["reply_markup"]={"inline_keyboard":[[{"text":"Boshqaruv paneli","web_app":{"url":url}}]]}
        if op in modes or op in actions or op in ("/start","/status","/panel","/help","/volume","/media"):
            if not c.bot_token:return jsonify(ok=True)
            try:requests.post("https://api.telegram.org/bot"+c.bot_token+"/sendMessage",json=out,timeout=8).raise_for_status()
            except requests.RequestException:pass
        return jsonify(ok=True)
    app.extensions["pc_control"]=c
    app.register_blueprint(bp)
    def bot_setup():
        if os.getenv("TELEGRAM_AUTO_SETUP")!="1" or not c.bot_token:return
        url=os.getenv("PC_PUBLIC_URL","").rstrip("/")
        secret=os.getenv("TELEGRAM_WEBHOOK_SECRET","")
        if not url.startswith("https://") or not secret or not c.allowed:return
        try:
            prefix="https://api.telegram.org/bot"+c.bot_token
            me=requests.get(prefix+"/getMe",timeout=10)
            print("Telegram getMe",me.status_code,bool(me.json().get("ok")),flush=True)
            if not me.ok or not me.json().get("ok"):
                c.integration_status["telegram"]="token_invalid";return
            existing=requests.get(prefix+"/getWebhookInfo",timeout=10)
            if not existing.ok or not existing.json().get("ok"):
                print("Telegram webhook read failed; no changes made",flush=True);return
            previous=existing.json().get("result",{}).get("url","")
            if previous and previous!=url+"/pc/telegram":
                c.integration_status["telegram"]="existing_webhook";print("Telegram webhook already points elsewhere; no changes made",flush=True);return
            for method,data in [
                ("setWebhook",{"url":url+"/pc/telegram","secret_token":secret,"allowed_updates":["message"]}),
                ("setChatMenuButton",{"menu_button":{"type":"web_app","text":"PC Control","web_app":{"url":url+"/pc/"}}}),
                ("setMyCommands",{"commands":[{"command":"start","description":"Boshqaruv paneli"},{"command":"status","description":"Holat"},{"command":"on","description":"Yoqish"},{"command":"off","description":"O'chirish: /off yes"},{"command":"cancel","description":"O'chirishni bekor qilish"},{"command":"ulash","description":"Faol rejim"},{"command":"uzish","description":"Kutish rejimi"},{"command":"eco","description":"Tejamkor rejim"},{"command":"auto","description":"Smart Auto"},{"command":"play","description":"Ijroni boshlash"},{"command":"pause","description":"Pauza"},{"command":"toggle","description":"Play/Pause"},{"command":"stop","description":"To‘xtatish"},{"command":"next","description":"Keyingi trek"},{"command":"prev","description":"Oldingi trek"},{"command":"mute","description":"Ovozni o‘chirish"},{"command":"unmute","description":"Ovozni tiklash"},{"command":"volume","description":"Ovoz: /volume 50"},{"command":"volup","description":"Ovoz +5%"},{"command":"voldown","description":"Ovoz -5%"},{"command":"media","description":"Media holati"}]})]:
                response=requests.post(prefix+"/"+method,json=data,timeout=10)
                print("Telegram setup",method,response.status_code, bool(response.json().get("ok")),flush=True)
                if not response.ok or not response.json().get("ok"):
                    c.integration_status["telegram"]="setup_failed";return
            c.integration_status["telegram"]="ok"
        except Exception: c.integration_status["telegram"]="setup_failed";print("Telegram setup failed; verify token",flush=True)
    threading.Thread(target=c.worker,daemon=True,name="pc-scheduler").start()
    threading.Thread(target=bot_setup,daemon=True,name="telegram-setup").start()
    def iot_check():
        if not c.plug.token:return
        try:
            data=c.plug.call("GET","user/info")
            c.integration_status["yandex"]="ok"
            print("Yandex IoT read check OK; devices:",len(data.get("devices",[])),flush=True)
        except Exception: c.integration_status["yandex"]="read_failed";print("Yandex IoT read check failed; verify SMART_HOME_API",flush=True)
    threading.Thread(target=iot_check,daemon=True,name="iot-check").start()
