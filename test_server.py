import tempfile,unittest,time,re
from datetime import datetime,timezone,timedelta
from pathlib import Path
from fastapi.testclient import TestClient
from server import create_app

class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.path=Path(self.temp.name)/'test.sqlite3';self.app=create_app(self.path,'random-server-secret-for-tests-only-12345','test-password-only-12345',False,True);self.c=TestClient(self.app)
        self.expiry=(datetime.now(timezone.utc)+timedelta(days=30)).date().isoformat()
    def tearDown(self): self.c.close(); self.temp.cleanup()
    def login(self):
        r=self.c.post('/api/admin/login',json={'password':'test-password-only-12345'});self.assertEqual(r.status_code,200);return {'X-CSRF-Token':r.json()['csrf']}
    def create(self,short=False):
        h=self.login();r=self.c.post('/api/admin/licenses',json={'expiry_date':self.expiry,'customer':'Test order','short':short},headers=h);self.assertEqual(r.status_code,200,r.text);return h,r.json()
    def test_health(self):
        r=self.c.get('/health');self.assertEqual(r.status_code,200);self.assertEqual(r.json(),{'status':'ok','service':'IMRAN-IDM-activation'})
    def test_admin_auth_and_csrf(self):
        self.assertEqual(self.c.get('/api/admin/licenses').status_code,401);self.assertEqual(self.c.post('/api/admin/login',json={'password':'wrong'}).status_code,401)
        h=self.login();self.assertEqual(self.c.get('/admin').status_code,200);self.assertEqual(self.c.get('/').status_code,200);self.assertEqual(self.c.post('/api/admin/licenses',json={'expiry_date':self.expiry}).status_code,403);self.assertEqual(self.c.post('/api/admin/logout',headers=h).status_code,200);self.assertEqual(self.c.get('/api/admin/licenses').status_code,401)
    def test_short_and_strong_unique(self):
        h,a=self.create(True); self.assertRegex(a['key'],r'^IMRAN-IDM-[A-HJ-NP-Z2-9]{4}$');b=self.c.post('/api/admin/licenses',json={'expiry_date':self.expiry},headers=h).json();self.assertRegex(b['key'],r'^IMRAN-IDM-(?:[A-HJ-NP-Z2-9]{4}-){3}[A-HJ-NP-Z2-9]{4}$');self.assertNotEqual(a['key'],b['key']);listing=self.c.get('/api/admin/licenses').json();self.assertNotIn(a['key'],str(listing))
    def test_activation_validate_revoke(self):
        h,a=self.create();self.assertEqual(self.c.post('/api/activate',json={'key':'IMRAN-IDM-0000'}).status_code,401);r=self.c.post('/api/activate',json={'key':a['key']});self.assertEqual(r.status_code,200);token=r.json()['token'];self.assertEqual(r.json()['expires'],a['expires']);
        for _ in range(3):self.assertEqual(self.c.post('/api/validate',json={'token':token}).status_code,200)
        self.assertEqual(self.c.post('/api/admin/licenses/'+a['id']+'/revoke',headers=h).status_code,200);self.assertEqual(self.c.post('/api/validate',json={'token':token}).status_code,401);self.assertEqual(self.c.post('/api/activate',json={'key':a['key']}).status_code,401)
    def test_expiry(self):
        h,a=self.create();r=self.c.post('/api/activate',json={'key':a['key']});token=r.json()['token'];
        with self.app.state.svc.db() as c:c.execute('UPDATE licenses SET expires=? WHERE id=?',(int(time.time())-1,a['id']))
        self.assertEqual(self.c.post('/api/validate',json={'token':token}).status_code,401);self.assertEqual(self.c.post('/api/activate',json={'key':a['key']}).status_code,401)
    def test_persistence(self):
        _,a=self.create();token=self.c.post('/api/activate',json={'key':a['key']}).json()['token'];new=create_app(self.path,'random-server-secret-for-tests-only-12345','test-password-only-12345',False,True)
        with TestClient(new) as other:self.assertEqual(other.post('/api/validate',json={'token':token}).status_code,200)
    def test_past_date(self):
        h=self.login();self.assertEqual(self.c.post('/api/admin/licenses',json={'expiry_date':'2000-01-01'},headers=h).status_code,400)
    def test_short_disabled(self):
        self.app.state.svc.short=False;h=self.login();r=self.c.post('/api/admin/licenses',json={'expiry_date':self.expiry,'short':True},headers=h);self.assertEqual(r.status_code,400)
if __name__=='__main__':unittest.main(verbosity=2)
