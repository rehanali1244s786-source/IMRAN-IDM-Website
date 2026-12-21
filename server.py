"""IMRAN IDM activation service. No secrets or real customer keys are shipped."""
from __future__ import annotations
import os, re, secrets, sqlite3, hashlib, hmac, time, threading
from collections import defaultdict, deque
from ipaddress import ip_address
from datetime import datetime, timezone
from pathlib import Path
from contextlib import contextmanager
from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.gzip import GZipMiddleware
from storefront import Storefront, StoreSettings

HERE=Path(__file__).resolve().parent
ALPHABET='ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
KEY_PATTERN=re.compile(r'IMRAN-IDM-[A-HJ-NP-Z2-9]{4}(?:-[A-HJ-NP-Z2-9]{4}){0,3}\Z')
COOKIE='imran_admin'

class Login(BaseModel):
    password: str=Field(max_length=1024)
class Create(BaseModel):
    expiry_date:str=Field(max_length=10)
    customer:str=Field(default='',max_length=120)
    short:bool=False
class KeyInput(BaseModel):
    key:str=Field(max_length=64)
class TokenInput(BaseModel):
    token:str=Field(max_length=128)

class DBConnection:
    """Small parameter adapter; never interpolate customer values into SQL."""
    def __init__(self, raw, postgres): self.raw=raw;self.postgres=postgres
    def execute(self,sql,params=()):
        return self.raw.execute(sql.replace('?', '%s') if self.postgres else sql,params)

class Service:
    def __init__(self, path, secret, password, secure=True, short=False, dsn=None):
        if len(secret)<32 or len(password)<16:raise ValueError('Admin password must be at least 16 characters, and server secret at least 32 characters.')
        self.dsn=dsn;self.postgres=bool(dsn);self.path=Path(path)
        if self.postgres:
            if not dsn.startswith(('postgres://','postgresql://')):raise ValueError('Use a PostgreSQL database URL.')
        else:
            self.path.parent.mkdir(parents=True,exist_ok=True)
        self.secret=secret.encode();self.password=password;self.secure=secure;self.short=short
        self.vercel=os.environ.get('VERCEL')=='1'
        with self.db() as c:
            if self.postgres:
                c.execute('SELECT pg_advisory_xact_lock(712613981)')
            else:
                c.execute('PRAGMA journal_mode=WAL')
            for sql in (
                'CREATE TABLE IF NOT EXISTS licenses(id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, label TEXT NOT NULL, customer TEXT NOT NULL, created BIGINT NOT NULL, expires BIGINT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0)',
                'CREATE TABLE IF NOT EXISTS activations(digest TEXT PRIMARY KEY, license_id TEXT NOT NULL REFERENCES licenses(id), created BIGINT NOT NULL, last_seen BIGINT NOT NULL)',
                'CREATE TABLE IF NOT EXISTS sessions(digest TEXT PRIMARY KEY, csrf TEXT NOT NULL, expires BIGINT NOT NULL)',
                'CREATE TABLE IF NOT EXISTS rate_limits(scope TEXT NOT NULL, ident TEXT NOT NULL, bucket BIGINT NOT NULL, hits INTEGER NOT NULL, expires BIGINT NOT NULL, PRIMARY KEY(scope,ident,bucket))',
                'CREATE INDEX IF NOT EXISTS rate_limits_expiry ON rate_limits(expires)',
                'CREATE TABLE IF NOT EXISTS storefront (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
                'CREATE TABLE IF NOT EXISTS fx_refresh (id INTEGER PRIMARY KEY, next_attempt BIGINT NOT NULL)',
                'INSERT INTO fx_refresh(id,next_attempt) VALUES(1,0) ON CONFLICT(id) DO NOTHING',
            ):c.execute(sql)
    @contextmanager
    def db(self):
        if self.postgres:
            import psycopg
            from psycopg.rows import dict_row
            raw=psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=5, prepare_threshold=None)
        else:
            raw=sqlite3.connect(self.path,timeout=10);raw.row_factory=sqlite3.Row;raw.execute('PRAGMA foreign_keys=ON')
        try:yield DBConnection(raw,self.postgres);raw.commit()
        except: raw.rollback();raise
        finally:raw.close()
    def limit(self, name, ident, maximum, seconds):
        # Shared, durable limits apply across every Vercel Function instance.
        now=int(time.time()); bucket=now//seconds
        with self.db() as c:
            row=c.execute(
                'INSERT INTO rate_limits(scope,ident,bucket,hits,expires) VALUES(?,?,?,?,?) ON CONFLICT(scope,ident,bucket) DO UPDATE SET hits=rate_limits.hits+1 RETURNING hits',
                (name,self.digest('limit',ident),bucket,1,(bucket+1)*seconds)
            ).fetchone()
            if secrets.randbelow(128)==0:c.execute('DELETE FROM rate_limits WHERE expires<=?',(now,))
        if row['hits']>maximum:raise HTTPException(429,'Too many attempts. Try again later.')
    def digest(self,kind,value):return hmac.new(self.secret,(kind+'\0'+value).encode(),hashlib.sha256).hexdigest()
    def auth(self,request,mutation=False):
        raw=request.cookies.get(COOKIE,''); now=int(time.time())
        if not raw:raise HTTPException(401,'Admin sign-in required.')
        with self.db() as c:r=c.execute('SELECT csrf,expires FROM sessions WHERE digest=?',(self.digest('session',raw),)).fetchone()
        if not r or r['expires']<=now:raise HTTPException(401,'Admin session expired. Sign in again.')
        if mutation and not secrets.compare_digest(r['csrf'],request.headers.get('x-csrf-token','')):raise HTTPException(403,'Invalid CSRF token.')
        return r['csrf']
    def ip(self,r):
        if self.vercel:
            # Vercel supplies this header at its trusted edge. Never trust an arbitrary proxy header locally.
            value=r.headers.get('x-vercel-forwarded-for','').split(',')[0].strip()
            try:return str(ip_address(value))
            except ValueError:pass
        return r.client.host if r.client else 'unknown'
    def expire(self,date):
        try:
            if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',date):raise ValueError()
            dt=datetime.strptime(date,'%Y-%m-%d').replace(tzinfo=timezone.utc,hour=23,minute=59,second=59); ts=int(dt.timestamp())
        except ValueError:raise HTTPException(400,'Enter a valid expiry date (YYYY-MM-DD).')
        if ts<=int(time.time()):raise HTTPException(400,'Expiry date must be in the future.')
        return ts
    def create(self,p):
        if p.short and not self.short:raise HTTPException(400,'Four-character keys are disabled. Use a stronger key.')
        now=int(time.time()); expires=self.expire(p.expiry_date)
        with self.db() as c:
            for _ in range(50):
                k='IMRAN-IDM-'+'-'.join(''.join(secrets.choice(ALPHABET) for _ in range(4)) for i in range(1 if p.short else 4))
                kid=secrets.token_hex(8); label='IMRAN-IDM-••••' if p.short else 'IMRAN-IDM-••••-••••-••••-'+k[-4:]
                if c.execute('INSERT INTO licenses(id,digest,label,customer,created,expires) VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING',(kid,self.digest('key',k),label,p.customer.strip(),now,expires)).rowcount==1:break
            else:raise HTTPException(503,'Could not allocate a unique key.')
        return {'key':k,'id':kid,'expires':expires,'label':label}
    def activate(self,key,r):
        self.limit('activate',self.ip(r),8,60);self.limit('activate-global','all',100,60)
        k=key.strip().upper();now=int(time.time());digest=self.digest('key',k)
        if not KEY_PATTERN.fullmatch(k):raise HTTPException(401,'Invalid or expired activation key.')
        with self.db() as c:
            row=c.execute('SELECT id,expires,revoked FROM licenses WHERE digest=?',(digest,)).fetchone()
            if not row or row['revoked'] or row['expires']<=now:raise HTTPException(401,'Invalid or expired activation key.')
            token=secrets.token_urlsafe(32);c.execute('INSERT INTO activations VALUES(?,?,?,?)',(self.digest('activation',token),row['id'],now,now))
        return {'token':token,'expires':row['expires'],'server_time':now}
    def validate(self,token,r):
        self.limit('validate',self.ip(r),120,60)
        now=int(time.time());digest=self.digest('activation',token)
        with self.db() as c:
            row=c.execute('SELECT l.expires,l.revoked FROM activations a JOIN licenses l ON l.id=a.license_id WHERE a.digest=?',(digest,)).fetchone()
            if not row or row['revoked'] or row['expires']<=now:raise HTTPException(401,'Activation expired, revoked or invalid.')
            c.execute('UPDATE activations SET last_seen=? WHERE digest=?',(now,digest))
        return {'expires':row['expires'],'server_time':now}

def create_app(data_path=None, secret=None, password=None, secure=None, short=None, dsn=None):
    # A saved SQLite file is only suitable for local or persistent-volume hosting.
    if dsn is None and data_path is None:
        dsn=os.environ.get('DATABASE_URL') or os.environ.get('POSTGRES_URL')
    if os.environ.get('VERCEL')=='1' and not dsn:
        raise RuntimeError('Configure a persistent PostgreSQL DATABASE_URL before deploying to Vercel.')
    svc=Service(data_path or os.environ.get('IMRAN_DB','data/activation.sqlite3'),secret or os.environ.get('IMRAN_SERVER_SECRET',''),password or os.environ.get('IMRAN_ADMIN_PASSWORD',''),secure if secure is not None else os.environ.get('IMRAN_LOCAL_DEV')!='1',short if short is not None else os.environ.get('IMRAN_ALLOW_SHORT_KEYS')=='1',dsn=dsn)
    app=FastAPI(title='IMRAN IDM Activation',docs_url=None,redoc_url=None,openapi_url=None)
    app.state.svc=svc
    shop=Storefront(svc);app.state.shop=shop
    app.add_middleware(GZipMiddleware, minimum_size=1000, compresslevel=4)
    @app.middleware('http')
    async def headers(request,call_next):
        response=await call_next(request)
        response.headers['X-Content-Type-Options']='nosniff';response.headers['X-Frame-Options']='DENY';response.headers['Referrer-Policy']='no-referrer'
        response.headers['Content-Security-Policy']="default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        if request.url.path.startswith(('/admin','/api/')):response.headers['Cache-Control']='no-store'
        if svc.secure:response.headers['Strict-Transport-Security']='max-age=31536000'
        return response
    @app.get('/health')
    def health():
        with svc.db() as c:c.execute('SELECT 1 FROM licenses LIMIT 1').fetchone()
        return {'status':'ok','service':'IMRAN-IDM-activation'}
    @app.get('/')
    def home():return FileResponse(HERE/'public/index.html',headers={'Cache-Control':'no-cache'})
    @app.get('/icon.png')
    def icon():return FileResponse(HERE/'public/icon.png',headers={'Cache-Control':'public, max-age=86400'})
    @app.get('/hero.webp')
    def hero():return FileResponse(HERE/'public/hero.webp',headers={'Cache-Control':'public, max-age=86400'})
    @app.get('/shop.js')
    def shop_js():return FileResponse(HERE/'public/shop.js',media_type='application/javascript',headers={'Cache-Control':'no-cache'})
    @app.get('/api/pricing')
    def pricing(currency:str='PKR'):
        if not re.fullmatch(r'[A-Z]{3}',currency):raise HTTPException(400,'Invalid currency code.')
        return shop.quote(currency)
    @app.get('/api/admin/pricing')
    def admin_pricing(r:Request):
        svc.auth(r);return shop.settings()
    @app.put('/api/admin/pricing')
    def save_pricing(p:StoreSettings,r:Request):
        svc.auth(r,True);return shop.save(p)
    @app.get('/admin')
    @app.get('/admin/')
    def admin():return FileResponse(HERE/'public/admin.html')
    @app.get('/api/admin/session')
    def session(r:Request):return {'csrf':svc.auth(r),'allow_short':svc.short}
    @app.post('/api/admin/login')
    def login(p:Login,r:Request,response:Response):
        svc.limit('login',svc.ip(r),5,300);svc.limit('login-global','all',40,300)
        if not secrets.compare_digest(p.password.encode(),svc.password.encode()):raise HTTPException(401,'Incorrect password.')
        raw=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(24);now=int(time.time());old=r.cookies.get(COOKIE)
        with svc.db() as c:
            c.execute('DELETE FROM sessions WHERE expires<=?',(now,))
            if old:c.execute('DELETE FROM sessions WHERE digest=?',(svc.digest('session',old),))
            c.execute('INSERT INTO sessions VALUES(?,?,?)',(svc.digest('session',raw),csrf,now+28800))
        response.set_cookie(COOKIE,raw,max_age=28800,httponly=True,secure=svc.secure,samesite='strict',path='/api/admin')
        return {'csrf':csrf,'allow_short':svc.short}
    @app.post('/api/admin/logout')
    def logout(r:Request,response:Response):
        svc.auth(r,True)
        with svc.db() as c:c.execute('DELETE FROM sessions WHERE digest=?',(svc.digest('session',r.cookies[COOKIE]),))
        response.delete_cookie(COOKIE,path='/api/admin',secure=svc.secure,httponly=True,samesite='strict');return {'ok':True}
    @app.get('/api/admin/licenses')
    def list_keys(r:Request):
        svc.auth(r);now=int(time.time())
        with svc.db() as c:
            rows=c.execute('SELECT l.id,l.label,l.customer,l.created,l.expires,l.revoked,COUNT(a.digest) AS activations FROM licenses l LEFT JOIN activations a ON a.license_id=l.id GROUP BY l.id ORDER BY l.created DESC,l.id DESC').fetchall()
        return {'licenses':[dict(row)|{'status':'Revoked' if row['revoked'] else ('Expired' if row['expires']<=now else 'Active')} for row in rows]}
    @app.post('/api/admin/licenses')
    def generate(p:Create,r:Request):svc.auth(r,True);return svc.create(p)
    @app.post('/api/admin/licenses/{kid}/revoke')
    def revoke(kid:str,r:Request):
        svc.auth(r,True)
        with svc.db() as c:
            if c.execute('UPDATE licenses SET revoked=1 WHERE id=?',(kid,)).rowcount!=1:raise HTTPException(404,'Key not found.')
        return {'ok':True}
    @app.post('/api/activate')
    def activate(p:KeyInput,r:Request):return svc.activate(p.key,r)
    @app.post('/api/validate')
    def validate(p:TokenInput,r:Request):return svc.validate(p.token,r)
    return app

if __name__=='__main__':
    import uvicorn
    uvicorn.run(create_app(),host=os.environ.get('IMRAN_BIND','127.0.0.1'),port=int(os.environ.get('PORT','8000')),proxy_headers=False,access_log=False)
