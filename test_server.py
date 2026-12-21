import tempfile,unittest,time,re,os
from unittest.mock import patch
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
    def test_pricing_admin_and_persistence(self):
        self.assertEqual(self.c.get('/api/pricing').json()['plans'],[])
        self.assertEqual(self.c.get('/api/admin/pricing').status_code,401)
        h=self.login();plans={'plans':[{'name':'Monthly','days':30,'price':'1500'},{'name':'Annual','days':365,'price':None}]}
        self.assertEqual(self.c.put('/api/admin/pricing',json=plans).status_code,403)
        self.assertEqual(self.c.put('/api/admin/pricing',json=plans,headers=h).status_code,200)
        with patch.object(self.app.state.shop,'maybe_refresh'):
            data=self.c.get('/api/pricing').json()
        self.assertEqual(data['plans'][0]['base_price'],'1500.00');self.assertEqual(len(data['plans']),1)
        self.assertEqual(data['whatsapp'],'923114257759');self.assertEqual(data['telegram'],'dockworldwide')
        new=create_app(self.path,'random-server-secret-for-tests-only-12345','test-password-only-12345',False,True)
        self.assertEqual(new.state.shop.settings().plans[0].price,'1500.00')
    def test_currency_conversion_and_fallback(self):
        h=self.login()
        self.c.put('/api/admin/pricing',json={'plans':[{'name':'Test','days':30,'price':'1000.00'}]},headers=h)
        shop=self.app.state.shop
        with shop.lock:
            shop.rates={'PKR':'1','USD':'0.004','EUR':'0.003'};shop.as_of=int(time.time());shop.next_update=int(time.time())+3600
        result=self.c.get('/api/pricing?currency=USD').json()
        self.assertEqual(result['currency'],'USD');self.assertEqual(result['plans'][0]['price'],'4.0000')
        self.assertEqual(self.c.get('/api/pricing?currency=EUR').json()['plans'][0]['price'],'3.0000')
        self.assertEqual(self.c.get('/api/pricing?currency=XXX').json()['currency'],'PKR')
        self.assertNotIn('rates',result)
        with shop.lock:shop.as_of=1
        with patch.object(shop,'maybe_refresh'):
            self.assertEqual(self.c.get('/api/pricing?currency=USD').json()['currency'],'PKR')
    def test_price_input_validation_and_assets(self):
        h=self.login()
        for bad in ['-1','NaN','1e5','123.456']:
            self.assertEqual(self.c.put('/api/admin/pricing',json={'plans':[{'name':'Bad','days':30,'price':bad}]},headers=h).status_code,422)
        self.assertEqual(self.c.get('/api/pricing?currency=invalid').status_code,400)
        self.assertEqual(self.c.get('/hero.webp').headers['content-type'],'image/webp')
        self.assertEqual(self.c.get('/shop.js').status_code,200)
        r=self.c.get('/',headers={'Accept-Encoding':'gzip'});self.assertEqual(r.headers.get('content-encoding'),'gzip')
    def test_persistent_rate_limit(self):
        svc=self.app.state.svc
        svc.limit('test-scope','test-client',2,3600)
        second=create_app(self.path,'random-server-secret-for-tests-only-12345','test-password-only-12345',False,True)
        second.state.svc.limit('test-scope','test-client',2,3600)
        from fastapi import HTTPException
        with self.assertRaises(HTTPException) as caught:svc.limit('test-scope','test-client',2,3600)
        self.assertEqual(caught.exception.status_code,429)
    def test_vercel_requires_postgres(self):
        with patch.dict(os.environ,{'VERCEL':'1'},clear=True):
            with self.assertRaisesRegex(RuntimeError,'PostgreSQL'):create_app(secret='a'*32,password='b'*16)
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
