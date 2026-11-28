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
if __name__=="__main__":unittest.main()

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
