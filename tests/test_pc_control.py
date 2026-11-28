import hashlib,hmac,json,unittest,tempfile,os,time
from urllib.parse import urlencode
from unittest.mock import Mock
from pc_control import telegram_user,Plug,Control

class TestSafety(unittest.TestCase):
    def test_telegram_auth(self):
        fields={"auth_date":"1000","user":json.dumps({"id":42})}
        key=hmac.new(b"WebAppData",b"test",hashlib.sha256).digest()
        fields["hash"]=hmac.new(key,"\n".join(k+"="+fields[k] for k in sorted(fields)).encode(),hashlib.sha256).hexdigest()
        raw=urlencode(fields)
        self.assertEqual(telegram_user(raw,"test",{"42"},1001),"42")
        self.assertIsNone(telegram_user(raw,"test",{"43"},1001))
        self.assertIsNone(telegram_user(raw,"test",{"42"},2000))
        self.assertIsNone(telegram_user(raw,"wrong",{"42"},1001))
    def test_shared_plug_never_used_for_pc(self):
        p=Plug("token","shared","shared")
        p.call=Mock()
        with self.assertRaises(ValueError):p.wake(lambda:False,True)
        p.call.assert_not_called()
    def test_offline_command_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            c=Control(os.path.join(d,"test.db"))
            with self.assertRaises(ValueError):c.execute("shutdown",{})
            with self.assertRaises(ValueError):c.validate("shutdown",{})
            with self.assertRaises(ValueError):c.validate("delete_files",{})
    def test_online_does_not_touch_plug(self):
        p=Plug("token","shared","dedicated");p.call=Mock()
        self.assertEqual(p.wake(lambda:True,True),"already_online")
        p.call.assert_not_called()
    def test_schedules_persist(self):
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"test.db")
            c=Control(path)
            jid=c.schedule("shutdown",{"confirm":True},time.time()+60)
            with Control(path).db() as db:
                self.assertEqual(db.execute("SELECT state FROM jobs WHERE id=?",(jid,)).fetchone()[0],"pending")

class TestNewSafety(unittest.TestCase):
    def test_dedicated_already_on_never_cycled(self):
        p=Plug("token","shared","dedicated");p.state=Mock(return_value=True);p.set=Mock()
        with self.assertRaises(ValueError):p.wake(lambda:False,True)
        p.set.assert_not_called()
    def test_shared_requires_explicit_confirmation(self):
        with tempfile.TemporaryDirectory() as d:
            c=Control(os.path.join(d,"db"));c.plug.shared="shared";c.plug.set=Mock()
            with self.assertRaises(ValueError):c.execute("plug_off",{})
            c.plug.set.assert_not_called()

class TestApi(unittest.TestCase):
    def test_protected_routes(self):
        from flask import Flask
        from unittest.mock import patch
        from pc_control import register
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{"PC_CONTROL_ENABLED":"1","PC_CONTROL_DB":os.path.join(d,"test.db"),"AGENT_SECRET":"test-agent","BOT_TOKEN":"test-bot","ADMIN_ID":"42"}), patch("pc_control.threading.Thread.start"):
            app=Flask("test")
            register(app)
            client=app.test_client()
            self.assertEqual(client.get("/pc/ready").status_code,200)
            self.assertEqual(client.get("/pc/status").status_code,401)
            self.assertEqual(client.post("/pc/action",json={"action":"shutdown"}).status_code,401)
            self.assertEqual(client.post("/pc/agent/poll",json={}).status_code,401)
            reply=client.post("/pc/agent/poll",headers={"X-Agent-Token":"test-agent"},json={"boot_id":"test","telemetry":{"ram":25}})
            self.assertEqual(reply.status_code,200)
            self.assertIsNone(reply.json["command"])
            fields={"auth_date":str(int(time.time())),"user":json.dumps({"id":42})}
            key=hmac.new(b"WebAppData",b"test-bot",hashlib.sha256).digest()
            fields["hash"]=hmac.new(key,"\n".join(k+"="+fields[k] for k in sorted(fields)).encode(),hashlib.sha256).hexdigest()
            hdr={"X-Telegram-Init-Data":urlencode(fields)}
            self.assertEqual(client.get("/pc/status",headers=hdr).json["online"],True)
            self.assertEqual(client.post("/pc/action",headers=hdr,json={"action":"shutdown"}).status_code,400)
            self.assertEqual(client.post("/pc/action",headers=hdr,json={"action":"volume_set","data":{"percent":50}}).status_code,200)
            command=client.post("/pc/agent/poll",headers={"X-Agent-Token":"test-agent"},json={"boot_id":"test","telemetry":{"ram":25}}).json["command"]
            self.assertEqual(command["action"],"volume_set")
            self.assertEqual(command["data"]["percent"],50)



class TestPlugSchedule(unittest.TestCase):
    def test_tokni_off_schedule_and_confirmed_state(self):
        with tempfile.TemporaryDirectory() as d:
            c=Control(os.path.join(d,"db"))
            c.plug.shared="shared";c.plug.token="dummy"
            c.plug.set=Mock();c.plug.state=Mock(return_value=False)
            due=time.time()+60
            with self.assertRaises(ValueError):c.schedule("plug_off",{},due)
            jid=c.schedule("plug_off",{"confirm":True},due)
            c.plug.set.assert_not_called()
            with self.assertRaises(ValueError):c.schedule("plug_off",{"confirm":True},due)
            with c.db() as db:db.execute("UPDATE jobs SET due=? WHERE id=?",(time.time()-1,jid))
            c.tick()
            c.plug.set.assert_called_once_with("shared",False)
            with c.db() as db:
                row=db.execute("SELECT state,note FROM jobs WHERE id=?",(jid,)).fetchone()
                self.assertEqual(tuple(row),("dispatched","power_confirmed"))
    def test_tokni_on_schedule(self):
        with tempfile.TemporaryDirectory() as d:
            c=Control(os.path.join(d,"db"));c.plug.shared="shared";c.plug.token="dummy"
            c.plug.set=Mock();c.plug.state=Mock(return_value=True)
            jid=c.schedule("plug_on",{"confirm":True},time.time()+60,"daily")
            with c.db() as db:db.execute("UPDATE jobs SET due=? WHERE id=?",(time.time()-1,jid))
            c.tick();c.plug.set.assert_called_once_with("shared",True)
            with c.db() as db:self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs WHERE state='pending'").fetchone()[0],1)


class TestSmartConnection(unittest.TestCase):
    def test_mode_persist_and_auto(self):
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"db");c=Control(path)
            self.assertEqual(c.effective_mode(),"standby")
            c.touch();self.assertEqual(c.effective_mode(),"active")
            c.last_activity=time.time()-301;self.assertEqual(c.effective_mode(),"eco")
            c.last_activity=time.time()-901;self.assertEqual(c.effective_mode(),"standby")
            c.set_mode("standby");c.touch();self.assertEqual(c.effective_mode(),"standby")
            self.assertEqual(Control(path).mode,"standby")
            with self.assertRaises(ValueError):c.set_mode("invalid")
    def test_protocol_online_window(self):
        with tempfile.TemporaryDirectory() as d:
            c=Control(os.path.join(d,"db"));c.boot_id="test";c.last_seen=time.time()-45
            self.assertFalse(c.online());c.protocol=3;self.assertTrue(c.online())
            c.last_seen=time.time()-80;self.assertFalse(c.online())
    def test_unified_legacy_delivery(self):
        from flask import Flask
        from unittest.mock import patch
        from pc_control import register
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{"PC_CONTROL_ENABLED":"1","PC_CONTROL_DB":os.path.join(d,"test.db"),"AGENT_SECRET":"test-agent"}), patch("pc_control.threading.Thread.start"):
            app=Flask("test3");register(app);c=app.extensions["pc_control"]
            c.legacy_take=Mock(return_value={"command":"volume_set","percent":40,"created_at":time.time()})
            r=app.test_client().post("/pc/agent/poll",headers={"X-Agent-Token":"test-agent"},json={"boot_id":"test","telemetry":{"ram":25},"protocol":3})
            self.assertEqual(r.status_code,200);self.assertEqual(r.json["protocol"],3)
            self.assertEqual(r.json["command"]["action"],"volume_set");self.assertEqual(r.json["command"]["data"]["percent"],40)


class TestLongPolling(unittest.TestCase):
    def test_wait_cap_and_preserve_telemetry(self):
        from flask import Flask
        from unittest.mock import patch
        from pc_control import register
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{"PC_CONTROL_ENABLED":"1","PC_CONTROL_DB":os.path.join(d,"test.db"),"AGENT_SECRET":"test-agent"}), patch("pc_control.threading.Thread.start"):
            app=Flask("wait");register(app);c=app.extensions["pc_control"]
            hdr={"X-Agent-Token":"test-agent"}
            client=app.test_client()
            data={"boot_id":"test","protocol":3,"telemetry":{"ram":42},"wait_seconds":0.2}
            with patch.object(c.signal,"wait_for",return_value=False) as wait:
                r=client.post("/pc/agent/poll",headers=hdr,json=data)
                self.assertEqual(r.status_code,200)
                self.assertEqual(wait.call_args.kwargs["timeout"],0.2)
            with patch.object(c.signal,"wait_for",return_value=False):
                client.post("/pc/agent/poll",headers=hdr,json={"boot_id":"test","protocol":3,"telemetry":{},"wait_seconds":0.2})
            self.assertEqual(c.telemetry,{"ram":42})
    def test_expired_command_not_delivered(self):
        from flask import Flask
        from unittest.mock import patch
        from pc_control import register
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{"PC_CONTROL_ENABLED":"1","PC_CONTROL_DB":os.path.join(d,"test.db"),"AGENT_SECRET":"test-agent"}), patch("pc_control.threading.Thread.start"):
            app=Flask("expiry");register(app);c=app.extensions["pc_control"]
            c.boot_id="test";c.last_seen=time.time()
            c.execute("shutdown",{})
            with c.db() as db:db.execute("UPDATE commands SET expires=?",(time.time()-1,))
            with patch.object(c.signal,"wait_for",return_value=False):
                r=app.test_client().post("/pc/agent/poll",headers={"X-Agent-Token":"test-agent"},json={"boot_id":"test","protocol":3,"telemetry":{}})
            self.assertIsNone(r.json["command"])
            with c.db() as db:self.assertEqual(db.execute("SELECT state FROM commands").fetchone()[0],"expired")


class TestMediaCommands(unittest.TestCase):
    def test_media_validation_and_version_gate(self):
        with tempfile.TemporaryDirectory() as d:
            c=Control(os.path.join(d,"db"));c.boot_id="test";c.last_seen=time.time()
            for a in ("play","pause","play_pause","stop","next","previous","mute","unmute"):
                self.assertEqual(c.validate(a,{}),{})
            for a in ("volume_up","volume_down"):
                self.assertEqual(c.validate(a,{}),{"count":5})
                with self.assertRaises(ValueError):c.validate(a,{"count":101})
            with self.assertRaises(ValueError):c.execute("play",{})
            c.telemetry={"agent_version":"3.1"}
            self.assertEqual(c.execute("play",{}),"queued")
            self.assertEqual(c.execute("pause",{}),"queued")
    def test_ack_submitted_distinct_from_completed(self):
        from flask import Flask
        from unittest.mock import patch
        from pc_control import register
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{"PC_CONTROL_ENABLED":"1","PC_CONTROL_DB":os.path.join(d,"test.db"),"AGENT_SECRET":"test-agent"}), patch("pc_control.threading.Thread.start"):
            app=Flask("media");register(app);c=app.extensions["pc_control"]
            c.boot_id="test";c.last_seen=time.time();c.telemetry={"agent_version":"3.1"}
            c.execute("play_pause",{})
            client=app.test_client();hdr={"X-Agent-Token":"test-agent"}
            r=client.post("/pc/agent/poll",headers=hdr,json={"boot_id":"test","protocol":3,"telemetry":{}})
            cid=r.json["command"]["id"]
            with patch.object(c.signal,"wait_for",return_value=False):
                client.post("/pc/agent/poll",headers=hdr,json={"boot_id":"test","protocol":3,"telemetry":{},"ack":{"id":cid,"state":"submitted"}})
            with c.db() as db:self.assertEqual(db.execute("SELECT state FROM commands WHERE id=?",(cid,)).fetchone()[0],"submitted")


class TestAlisaMedia(unittest.TestCase):
    def test_pause_boolean_and_offline(self):
        import importlib
        from unittest.mock import patch
        with patch.dict(os.environ,{"PC_CONTROL_ENABLED":"0"}):
            main=importlib.import_module("main")
        c=Mock()
        c.online.return_value=True
        c.telemetry={"agent_version":"3.1"}
        c.validate.side_effect=lambda a,d:d
        client=main.app.test_client()
        with patch.dict(main.app.extensions,{"pc_control":c}),patch.object(main,"check_access_token",return_value=(True,"test")):
            for value,action in [(True,"pause"),(False,"play")]:
                r=client.post("/v1.0/user/devices/action",json={"payload":{"devices":[{"id":main.MEDIA_ID,"capabilities":[{"type":"devices.capabilities.toggle","state":{"instance":"pause","value":value}}]}]}})
                self.assertEqual(r.status_code,200)
                c.execute.assert_called_with(action,{"_source":"yandex"})
            c.online.return_value=False
            c.execute.reset_mock()
            r=client.post("/v1.0/user/devices/action",json={"payload":{"devices":[{"id":main.MEDIA_ID,"capabilities":[{"type":"devices.capabilities.toggle","state":{"instance":"pause","value":True}}]}]}})
            self.assertIn("DEVICE_UNREACHABLE",r.get_data(as_text=True))
            c.execute.assert_not_called()


class TestYandexSplit(unittest.TestCase):
    def test_catalog_and_isolation(self):
        import main
        from unittest.mock import patch
        catalog=main.device_catalog()
        self.assertEqual([d["id"] for d in catalog],[main.DEVICE_ID,main.MEDIA_ID])
        self.assertEqual([c["type"] for c in catalog[0]["capabilities"]],["devices.capabilities.on_off","devices.capabilities.range","devices.capabilities.toggle"])
        c=Mock()
        c.validate.side_effect=lambda a,d:d
        c.online.return_value=True
        c.telemetry={"agent_version":"3.1","media":{"status":"paused"},"volume":42,"muted":False}
        c.quick_timer.return_value=None
        with patch.dict(main.app.extensions,{"pc_control":c}),patch.object(main,"check_access_token",return_value=(True,{"user_id":"test"})):
            client=main.app.test_client()
            def act(did,kind,instance,value,**extra):
                return client.post("/v1.0/user/devices/action",json={"payload":{"devices":[{"id":did,"capabilities":[{"type":"devices.capabilities."+kind,"state":{"instance":instance,"value":value,**extra}}]}]}}).json["payload"]["devices"][0]["capabilities"][0]["state"]["action_result"]
            self.assertEqual(act(main.DEVICE_ID,"on_off","on",False)["status"],"DONE")
            c.execute.assert_called_with("shutdown",{"confirm":True})
            self.assertEqual(act(main.DEVICE_ID,"on_off","on",True)["status"],"DONE")
            c.execute.assert_called_with("pc_on",{})
            self.assertEqual(act(main.MEDIA_ID,"on_off","on",False)["status"],"DONE")
            c.execute.assert_called_with("pause",{"_source":"yandex"})
            self.assertEqual(act(main.MEDIA_ID,"on_off","on",True)["status"],"DONE")
            c.execute.assert_called_with("play",{"_source":"yandex"})
            self.assertEqual(act(main.MEDIA_ID,"range","channel",-1,relative=True)["status"],"DONE")
            c.execute.assert_called_with("previous",{"_source":"yandex"})
            self.assertEqual(act(main.MEDIA_ID,"range","channel",1,relative=True)["status"],"DONE")
            c.execute.assert_called_with("next",{"_source":"yandex"})
            c.execute.reset_mock()
            self.assertEqual(act(main.DEVICE_ID,"range","channel",30)["status"],"DONE")
            c.set_quick_timer.assert_called_with(30,"yandex")
            self.assertEqual(act(main.DEVICE_ID,"toggle","pause",True)["status"],"DONE")
            c.set_quick_timer.assert_called_with(0,"yandex")
            self.assertEqual(act(main.MEDIA_ID,"range","channel",30)["status"],"ERROR")
            c.execute.assert_not_called()
            q=client.post("/v1.0/user/devices/query",json={"devices":[{"id":main.DEVICE_ID},{"id":main.MEDIA_ID}]}).json["payload"]["devices"]
            self.assertEqual(len(q[0]["capabilities"]),3)
            self.assertEqual({v["state"]["instance"]:v["state"]["value"] for v in q[1]["capabilities"]},{"on":False,"pause":True,"mute":False,"volume":42})
            r=client.get("/v1.0/user/devices").json["payload"]["devices"]
            self.assertEqual(len(r),2)
    def test_media_offline_does_not_control_power(self):
        import main
        from unittest.mock import patch
        c=Mock();c.online.return_value=False
        with patch.dict(main.app.extensions,{"pc_control":c}),patch.object(main,"check_access_token",return_value=(True,{})):
            r=main.app.test_client().post("/v1.0/user/devices/action",json={"payload":{"devices":[{"id":main.MEDIA_ID,"capabilities":[{"type":"devices.capabilities.on_off","state":{"instance":"on","value":False}}]}]}})
            self.assertIn("DEVICE_UNREACHABLE",r.get_data(as_text=True))
            c.execute.assert_not_called()


class TestSharedQuickTimer(unittest.TestCase):
    def test_replace_cancel_persist_and_isolation(self):
        with tempfile.TemporaryDirectory() as d:
            path=os.path.join(d,"db");c=Control(path)
            regular=c.schedule("shutdown",{"confirm":True},time.time()+1000)
            q=c.set_quick_timer(60,"yandex")
            self.assertAlmostEqual(q["due"],time.time()+3600,delta=2)
            self.assertEqual(Control(path).quick_timer()["id"],q["id"])
            q2=c.set_quick_timer(15,"mini_app")
            self.assertNotEqual(q["id"],q2["id"])
            c.set_quick_timer(0,"yandex");self.assertIsNone(c.quick_timer())
            with c.db() as db:
                self.assertEqual(db.execute("SELECT state FROM jobs WHERE id=?",(regular,)).fetchone()[0],"pending")
                self.assertEqual(db.execute("SELECT state FROM jobs WHERE id=?",(q2["id"],)).fetchone()[0],"cancelled")
            for n in (True,-1,1441,1.5):
                with self.assertRaises(ValueError):c.set_quick_timer(n)
    def test_expiry_dispatch_once(self):
        with tempfile.TemporaryDirectory() as d:
            c=Control(os.path.join(d,"db"));q=c.set_quick_timer(60,"yandex")
            c.execute=Mock(return_value="queued")
            with c.db() as db:db.execute("UPDATE jobs SET due=? WHERE id=?",(time.time()-1,q["id"]))
            c.tick();c.tick()
            self.assertEqual(c.execute.call_count,1)
            self.assertEqual(c.execute.call_args.args[0],"shutdown")
    def test_cancel_prevents_dispatch(self):
        with tempfile.TemporaryDirectory() as d:
            c=Control(os.path.join(d,"db"));q=c.set_quick_timer(1,"yandex");c.set_quick_timer(0,"mini_app")
            c.execute=Mock()
            with c.db() as db:db.execute("UPDATE jobs SET due=? WHERE id=?",(time.time()-1,q["id"]))
            c.tick();c.execute.assert_not_called()
if __name__=="__main__":unittest.main()
