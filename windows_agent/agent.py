"""PC Control Windows Agent. Only explicit allowlisted actions; no file deletion."""
import os, sys, time, json, socket, ctypes, threading, subprocess, queue, uuid, secrets
from pathlib import Path
import requests
import psutil
import tkinter as tk
from flask import Flask, request, jsonify

BASE = 'https://alisa-kompyuter-production.up.railway.app'
CONFIG = Path(__file__).with_name('config.json')
settings = json.loads(CONFIG.read_text(encoding='utf-8-sig')) if CONFIG.exists() else {}
SECRET = os.getenv('AGENT_SECRET') or settings.get('AGENT_SECRET', '')
BASE = (os.getenv('RAILWAY_URL') or settings.get('RAILWAY_URL') or BASE).rstrip('/')
POLL = 3
BOOT = str(uuid.uuid4())  # new session on every agent restart
INBOX = queue.Queue(maxsize=64)
ACKS = queue.Queue()
HEADERS = {'X-Agent-Token': SECRET}
CREATE = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
app = Flask(__name__)
MEDIA = {'play_pause':0xB3, 'next':0xB0, 'previous':0xB1, 'stop':0xB2}
ALLOWED = set(MEDIA) | {'mute','unmute','volume_up','volume_down','volume_set','shutdown','restart','sleep','hibernate','shutdown_after','cancel_shutdown','analyze'}


def run(args):
    return subprocess.run(args, capture_output=True, timeout=20, creationflags=CREATE).returncode == 0


def audio():
    from pycaw.pycaw import AudioUtilities
    return AudioUtilities.GetSpeakers().EndpointVolume


def key(code):
    ctypes.windll.user32.keybd_event(code,0,0,0)
    ctypes.windll.user32.keybd_event(code,0,2,0)


def telemetry():
    ram=psutil.virtual_memory(); bat=psutil.sensors_battery()
    now=time.monotonic()
    disk_cache=getattr(telemetry,'disk_cache',(0,[]))
    if not disk_cache[0] or now-disk_cache[0]>=300:
        disks=[]
        for p in psutil.disk_partitions(all=False):
            try:
                d=psutil.disk_usage(p.mountpoint)
                disks.append({'drive':p.device,'total_gb':round(d.total/2**30,1),'free_gb':round(d.free/2**30,1)})
            except (OSError,PermissionError): pass
        telemetry.disk_cache=(now,disks)
    else: disks=disk_cache[1]
    proc_cache=getattr(telemetry,'proc_cache',(0,[]))
    if not proc_cache[0] or now-proc_cache[0]>=60:
        procs=[]
        for p in psutil.process_iter(['name','memory_info']):
            try:
                m=p.info['memory_info']
                if m: procs.append({'name':p.info['name'],'ram_mb':round(m.rss/2**20,1)})
            except (psutil.Error,TypeError): pass
        procs.sort(key=lambda p:p['ram_mb'],reverse=True)
        telemetry.proc_cache=(now,procs)
    else: procs=proc_cache[1]
    n=psutil.net_io_counters(); now=time.monotonic(); old=getattr(telemetry,'net',None); telemetry.net=(now,n)
    speed=None if not old else {'download_mbps':round(max(0,n.bytes_recv-old[1].bytes_recv)*8/(now-old[0])/1e6,3),'upload_mbps':round(max(0,n.bytes_sent-old[1].bytes_sent)*8/(now-old[0])/1e6,3)}
    try: ip=socket.gethostbyname(socket.gethostname())
    except OSError: ip=None
    return {'hostname':socket.gethostname(),'ip':ip,'cpu':psutil.cpu_percent(),'gpu':None,'temperature':None,'ram':ram.percent,'ram_available_mb':round(ram.available/2**20),'ram_total_gb':round(ram.total/2**30,1),'disks':disks[:20],'processes':procs[:10],'battery':None if bat is None else {'percent':bat.percent,'plugged':bat.power_plugged},'network':speed,'uptime':int(time.time()-psutil.boot_time()),'volume':None,'muted':None}


def poll():
    s=requests.Session(); sample={}; sampled=0; ack=None
    mode='standby'; interval=60; failures=0; unified=False
    psutil.cpu_percent(None)
    while True:
        try:
            now=time.monotonic()
            fresh=not sample or now-sampled>=interval
            if fresh:
                sample=telemetry(); sampled=now
            if ack is None:
                try: ack=ACKS.get_nowait()
                except queue.Empty: pass
            wait_seconds=max(.2,min(25,interval-(time.monotonic()-sampled)))
            payload={'boot_id':BOOT,'telemetry':sample if fresh or not unified else {},'ack':ack,'protocol':3,'sampled':fresh,'wait_seconds':wait_seconds}
            r=s.post(BASE+'/pc/agent/poll',headers=HEADERS,json=payload,timeout=(5,40))
            if r.status_code==200:
                d=r.json(); ack=None; c=d.get('command')
                if c: INBOX.put_nowait(c)
                unified=d.get('protocol')==3
                new_mode=d.get('effective_mode','standby')
                interval={'active':2,'eco':30,'standby':60}.get(new_mode,60)
                if new_mode!=mode or d.get('sample_now'): sampled=0
                mode=new_mode
                failures=0
                if unified:
                    # Server holds the request until a command, mode change or heartbeat.
                    # Small pause prevents a runaway request loop on an unexpected response.
                    time.sleep(.15)
                    continue
            elif r.status_code not in (404,405):
                r.raise_for_status()
            # Backward compatibility until the v3 server has been deployed.
            r=s.get(BASE+'/agent/poll',headers=HEADERS,timeout=(5,10)); r.raise_for_status()
            d=r.json(); a=d.get('command')
            if a in ALLOWED: INBOX.put_nowait({'action':a,'data':d})
            failures=0; unified=False; time.sleep(3)
        except (requests.RequestException,ValueError,queue.Full,OSError,psutil.Error) as e:
            failures+=1; unified=False; sampled=0
            print('Connection:',type(e).__name__,flush=True)
            time.sleep((5,15,30,60,120)[min(failures-1,4)])


class Agent:
    def __init__(self,root):
        self.root=root; self.timer=None; self.dialog=None; self.deadline=0; self.pending=None; self.generation=0
    def ack(self,c,state):
        if c.get('id'): ACKS.put({'id':c['id'],'state':state})
    def cancel(self):
        self.generation+=1
        if self.timer is not None: self.root.after_cancel(self.timer); self.timer=None
        if self.dialog is not None: self.dialog.destroy(); self.dialog=None
        if self.pending: self.ack(self.pending,'failed'); self.pending=None
    def prompt(self,c):
        self.cancel(); self.pending=c; action=c['action']; self.deadline=time.monotonic()+30
        w=tk.Toplevel(self.root); self.dialog=w; w.title('PC Control — tasdiqlash'); w.attributes('-topmost',True); w.resizable(False,False)
        text=tk.StringVar(); tk.Label(w,textvariable=text,padx=24,pady=18,font=('Segoe UI',12)).pack()
        row=tk.Frame(w); row.pack(pady=(0,16)); gen=self.generation
        def finish(yes):
            if gen!=self.generation: return
            self.pending=None; self.cancel()
            if not yes: self.ack(c,'failed'); return
            # /t 0, never /f; Windows can block on unsaved work.
            try: ok=run(['shutdown.exe','/r' if action=='restart' else '/s','/t','0'])
            except Exception: ok=False
            self.ack(c,'submitted' if ok else 'failed')
        def tick():
            if gen!=self.generation:return
            left=max(0,int(self.deadline-time.monotonic()+0.999))
            text.set(('Qayta yuklash' if action=='restart' else 'Kompyuterni o‘chirish')+f' — {left} soniya\nIshlaringizni saqlang. Rad etish mumkin.')
            if left==0: self.timer=None; finish(True)
            else: self.timer=self.root.after(200,tick)
        tk.Button(row,text='Tasdiqlash',command=lambda:finish(True),width=14).pack(side='left',padx=6)
        tk.Button(row,text='Rad etish',command=lambda:finish(False),width=14).pack(side='left',padx=6)
        w.protocol('WM_DELETE_WINDOW',lambda:finish(False)); w.update_idletasks(); w.lift(); tick()
    def execute(self,c):
        a=c.get('action'); d=c.get('data') or {}
        if a not in ALLOWED or (c.get('expires') and time.time()>c['expires']): self.ack(c,'failed'); return
        try:
            if a in ('shutdown','restart'): self.prompt(c); return
            if a=='shutdown_after':
                seconds=int(d['seconds'])
                if not 1<=seconds<=86400: raise ValueError('timer')
                self.cancel(); self.pending=c
                def due():
                    self.timer=None; self.pending=None; self.prompt(dict(c,action='shutdown'))
                self.timer=self.root.after(seconds*1000,due); return
            if a=='cancel_shutdown': self.cancel(); ok=True
            elif a in MEDIA: key(MEDIA[a]); ok=True
            elif a in ('mute','unmute','volume_set','volume_up','volume_down'):
                ep=audio()
                if a=='mute': ep.SetMute(bool(d['value']) if 'value' in d else True,None)
                elif a=='unmute': ep.SetMute(False,None)
                else:
                    val=int(d.get('percent',0)) if a=='volume_set' else round(ep.GetMasterVolumeLevelScalar()*100)+(1 if a=='volume_up' else -1)*int(d.get('count',1))
                    ep.SetMasterVolumeLevelScalar(max(0,min(100,val))/100,None)
                ok=True
            elif a=='hibernate': ok=run(['shutdown.exe','/h'])
            elif a=='sleep': ok=bool(ctypes.windll.powrprof.SetSuspendState(False,False,False))
            elif a=='analyze': ok=True  # monitoring only, no deletion or termination
            else:ok=False
            self.ack(c,'completed' if ok else 'failed')
        except Exception as e: print('Action:',a,type(e).__name__,flush=True); self.ack(c,'failed')
    def drain(self):
        try:
            while True:self.execute(INBOX.get_nowait())
        except queue.Empty:pass
        finally:self.root.after(200,self.drain)

@app.get('/')
def health():return jsonify(status='ok',agent='Windows Agent v3')
@app.post('/command')
def local():
    if not SECRET or not secrets.compare_digest(request.headers.get('X-Agent-Token',''),SECRET):return jsonify(ok=False),401
    d=request.get_json(silent=True) or {}; a=d.get('command')
    if a not in ALLOWED:return jsonify(ok=False),400
    try:INBOX.put_nowait({'action':a,'data':d})
    except queue.Full:return jsonify(ok=False),503
    return jsonify(ok=True,queued=True)

if __name__=='__main__':
    if os.name!='nt':sys.exit('Windows only')
    if not SECRET:sys.exit('AGENT_SECRET sozlanmagan')
    mutex=ctypes.windll.kernel32.CreateMutexW(None,False,'Local\\PCControlAgentV2')
    if ctypes.windll.kernel32.GetLastError()==183:sys.exit('Agent already running')
    import comtypes
    comtypes.CoInitialize()
    root=tk.Tk(); root.withdraw(); agent=Agent(root)
    threading.Thread(target=poll,daemon=True).start()
    threading.Thread(target=lambda:app.run(host='127.0.0.1',port=5050,debug=False,use_reloader=False),daemon=True).start()
    root.after(100,agent.drain); root.mainloop()
