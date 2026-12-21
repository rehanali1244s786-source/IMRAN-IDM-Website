/** Netlify Functions implementation of IMRAN IDM's activation and pricing API. */
import {createHmac,randomBytes,randomInt,timingSafeEqual} from 'node:crypto';

const COOKIE='imran_admin';
const ALPHABET='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const KEY_RE=/^IMRAN-IDM-[A-HJ-NP-Z2-9]{4}(?:-[A-HJ-NP-Z2-9]{4}){0,3}$/;
const DAY=86400;
const BASE='PKR';
const WHATSAPP='923114257759';
const TELEGRAM='dockworldwide';
const DEFAULT_PLANS=[{name:'Starter',days:30,price:null},{name:'Standard',days:90,price:null},{name:'Annual',days:365,price:null}];
const nowSeconds=()=>Math.floor(Date.now()/1000);
const asNumber=v=>Number(v);
const randomToken=n=>randomBytes(n).toString('base64url');

class HttpError extends Error {constructor(status,message){super(message);this.status=status;}}
function requireString(value, maxLength, label) {
  if(typeof value!=='string'||value.length>maxLength)throw new HttpError(422,'Invalid '+label+'.');
  return value;
}
function parseExpiry(date,now) {
  requireString(date,10,'expiry date');
  if(!/^\d{4}-\d{2}-\d{2}$/.test(date))throw new HttpError(400,'Enter a valid expiry date (YYYY-MM-DD).');
  const end=new Date(date+'T23:59:59Z');
  if(!Number.isFinite(end.getTime())||end.toISOString().slice(0,10)!==date||end.getTime()/1000<=now)throw new HttpError(400,'Expiry date must be a valid future date.');
  return Math.floor(end.getTime()/1000);
}
function getCookie(req) {
  for(const entry of (req.headers.get('cookie')||'').split(';')){
    const [key,...rest]=entry.trim().split('=');
    if(key===COOKIE){const value=rest.join('=');return /^[A-Za-z0-9_-]{1,128}$/.test(value)?value:'';}
  }
  return '';
}
function makeCookie(value,maxAge){return COOKIE+'='+value+'; Path=/api/admin; Max-Age='+maxAge+'; Secure; HttpOnly; SameSite=Strict';}
function secureEqual(a,b) {
  if(typeof a!=='string'||typeof b!=='string')return false;
  const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y);
}
function normalizePlans(body){
  if(!body||!Array.isArray(body.plans)||body.plans.length<1||body.plans.length>6)throw new HttpError(422,'Enter between one and six plans.');
  return body.plans.map(p=>{
    if(!p||typeof p!=='object')throw new HttpError(422,'Invalid plan.');
    const name=requireString(p.name,45,'plan name').trim();
    if(!name||!Number.isInteger(p.days)||p.days<1||p.days>3650)throw new HttpError(422,'Enter a plan name and duration between 1 and 3650 days.');
    let price=p.price;
    if(price==null||price==='')price=null;
    else {
      if(typeof price!=='string'||!/^\d{1,8}(?:\.\d{1,2})?$/.test(price))throw new HttpError(422,'Enter a nonnegative PKR amount with at most two decimal places.');
      price=Number(price).toFixed(2);
    }
    return {name,days:p.days,price};
  });
}
function response(data,status=200,extra={}) {
  return Response.json(data,{status,headers:{
    'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY',
    'Referrer-Policy':'no-referrer','Strict-Transport-Security':'max-age=31536000',...extra
  }});
}
async function bodyJson(req){
  const length=Number(req.headers.get('content-length')||0);
  if(length>16384)throw new HttpError(413,'Request too large.');
  if(!(req.headers.get('content-type')||'').startsWith('application/json'))throw new HttpError(415,'JSON is required.');
  const raw=await req.text();
  if(Buffer.byteLength(raw)>16384)throw new HttpError(413,'Request too large.');
  try{const data=JSON.parse(raw);if(!data||typeof data!=='object'||Array.isArray(data))throw Error();return data;}
  catch{throw new HttpError(400,'Invalid JSON request.');}
}
function trustedIp(context){return typeof context?.ip==='string'&&context.ip.length<=64?context.ip:'unknown';}

export function createHandler({query,secret,password,allowShort=false,clock=nowSeconds,fetcher=globalThis.fetch}) {
  if(typeof query!=='function'||typeof secret!=='string'||secret.length<32||typeof password!=='string'||password.length<16)throw new Error('Production configuration required.');
  const digest=(kind,value)=>createHmac('sha256',secret).update(kind+'\0'+value).digest('hex');
  const passwordDigest=digest('password',password);
  const rows=async(sql,params=[]) => (await query(sql,params)).rows;
  const one=async(sql,params=[]) => (await rows(sql,params))[0];
  const change=async(sql,params=[]) => (await query(sql,params)).rowCount;
  async function limit(scope,ident,maximum,seconds){
    const now=clock(),bucket=Math.floor(now/seconds);
    const r=await one('INSERT INTO rate_limits(scope,ident,bucket,hits,expires) VALUES($1,$2,$3,1,$4) ON CONFLICT(scope,ident,bucket) DO UPDATE SET hits=rate_limits.hits+1 RETURNING hits',[scope,digest('limit',ident),bucket,(bucket+1)*seconds]);
    if(randomInt(128)===0)await change('DELETE FROM rate_limits WHERE expires<=$1',[now]);
    if(asNumber(r.hits)>maximum)throw new HttpError(429,'Too many attempts. Try again later.');
  }
  async function auth(req,mutation=false){
    const token=getCookie(req);
    if(!token)throw new HttpError(401,'Admin sign-in required.');
    const session=await one('SELECT csrf,expires FROM sessions WHERE digest=$1',[digest('session',token)]);
    if(!session||asNumber(session.expires)<=clock())throw new HttpError(401,'Admin session expired. Sign in again.');
    if(mutation&&!secureEqual(session.csrf,req.headers.get('x-csrf-token')||''))throw new HttpError(403,'Invalid CSRF token.');
    return session;
  }
  async function settings(){
    const row=await one("SELECT value FROM storefront WHERE key='settings'");
    return {plans:row?normalizePlans(JSON.parse(row.value)):DEFAULT_PLANS.map(p=>({...p}))};
  }
  async function readRates(){
    const row=await one("SELECT value FROM storefront WHERE key='fx'");
    if(!row)return null;
    try{return JSON.parse(row.value);}catch{return null;}
  }
  async function refreshRates(cached){
    const now=clock();
    if(cached?.rates&&now<cached.next_update)return cached;
    const locked=await change('UPDATE fx_refresh SET next_attempt=$1 WHERE id=1 AND next_attempt<=$2',[now+3600,now]);
    if(!locked)return await readRates();
    try{
      const res=await fetcher('https://open.er-api.com/v6/latest/PKR',{signal:AbortSignal.timeout(4500),headers:{Accept:'application/json','User-Agent':'IMRAN-IDM-Storefront/1.0'}});
      if(!res.ok)throw Error('Rate provider unavailable');
      const payload=await res.json(),rates={};
      const asOf=Number(payload.time_last_update_unix),updated=Number(payload.time_next_update_unix);
      if(payload.result!=='success'||payload.base_code!==BASE||!Number.isFinite(asOf)||asOf<=now-7*DAY||asOf>now+3600||!Number.isFinite(updated)||updated<=asOf)throw Error('Invalid rate snapshot');
      for(const [code,value] of Object.entries(payload.rates||{})) {
        const rate=Number(value);
        if(/^[A-Z]{3}$/.test(code)&&Number.isFinite(rate)&&rate>0&&rate<1e9)rates[code]=String(rate);
      }
      if(Object.keys(rates).length<30||!rates.USD)throw Error('Incomplete currency snapshot');
      rates.PKR='1';
      const next=Math.max(now+3600,Math.min(updated,now+DAY));
      const data={rates,as_of:asOf,next_update:next};
      await change("INSERT INTO storefront(key,value) VALUES('fx',$1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[JSON.stringify(data)]);
      await change('UPDATE fx_refresh SET next_attempt=$1 WHERE id=1',[next]);
      return data;
    } catch {return cached;}
  }
  async function pricing(req){
    const selected=new URL(req.url).searchParams.get('currency')||BASE;
    if(!/^[A-Z]{3}$/.test(selected))throw new HttpError(400,'Invalid currency code.');
    const active=(await settings()).plans.filter(p=>p.price!==null);
    let cached=active.length?await refreshRates(await readRates()):null;
    const valid=cached&&cached.rates&&clock()-cached.as_of<7*DAY;
    const rates=valid?cached.rates:{PKR:'1'};
    const currency=Object.hasOwn(rates,selected)?selected:BASE;
    const plans=active.map(p=>({name:p.name,days:p.days,base_price:p.price,price:(Number(p.price)*Number(rates[currency])).toFixed(4)}));
    return {base_currency:BASE,currency,currencies:Object.keys(rates).sort(),rate_date:valid?cached.as_of:null,refreshing:false,plans,telegram:TELEGRAM,whatsapp:WHATSAPP};
  }
  async function login(req,ip){
    const data=await bodyJson(req),pass=requireString(data.password,1024,'password');
    await limit('login',ip,5,300);await limit('login-global','all',40,300);
    if(!secureEqual(digest('password',pass),passwordDigest))throw new HttpError(401,'Incorrect password.');
    const raw=randomToken(32),csrf=randomToken(24),now=clock();
    await change('DELETE FROM sessions WHERE expires<=$1',[now]);
    const old=getCookie(req);if(old)await change('DELETE FROM sessions WHERE digest=$1',[digest('session',old)]);
    await change('INSERT INTO sessions(digest,csrf,expires) VALUES($1,$2,$3)',[digest('session',raw),csrf,now+28800]);
    return response({csrf,allow_short:allowShort},200,{'Set-Cookie':makeCookie(raw,28800)});
  }
  async function createLicense(req){
    await auth(req,true);
    const data=await bodyJson(req),now=clock();
    const expires=parseExpiry(data.expiry_date,now);
    const customer=data.customer==null?'':requireString(data.customer,120,'customer').trim();
    if(data.short!==undefined&&typeof data.short!=='boolean')throw new HttpError(422,'Invalid key format.');
    const short=data.short===true;
    if(short&&!allowShort)throw new HttpError(400,'Four-character keys are disabled. Use a stronger key.');
    for(let i=0;i<50;i++){
      const groups=Array.from({length:short?1:4},()=>Array.from({length:4},()=>ALPHABET[randomInt(ALPHABET.length)]).join(''));
      const key='IMRAN-IDM-'+groups.join('-'),id=randomBytes(8).toString('hex');
      const label=short?'IMRAN-IDM-••••':'IMRAN-IDM-••••-••••-••••-'+groups.at(-1);
      const inserted=await change('INSERT INTO licenses(id,digest,label,customer,created,expires) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING',[id,digest('key',key),label,customer,now,expires]);
      if(inserted===1)return {key,id,expires,label};
    }
    throw new HttpError(503,'Could not allocate a unique key.');
  }
  async function activate(req,ip){
    const data=await bodyJson(req),key=requireString(data.key,64,'key').trim().toUpperCase(),now=clock();
    await limit('activate',ip,8,60);await limit('activate-global','all',100,60);
    if(!KEY_RE.test(key))throw new HttpError(401,'Invalid or expired activation key.');
    const token=randomToken(32);
    const row=await one('INSERT INTO activations(digest,license_id,created,last_seen) SELECT $1,id,$2,$2 FROM licenses WHERE digest=$3 AND revoked=0 AND expires>$2 RETURNING license_id',[digest('activation',token),now,digest('key',key)]);
    if(!row)throw new HttpError(401,'Invalid or expired activation key.');
    const license=await one('SELECT expires FROM licenses WHERE id=$1',[row.license_id]);
    return {token,expires:asNumber(license.expires),server_time:now};
  }
  async function validate(req,ip){
    const data=await bodyJson(req),token=requireString(data.token,128,'token'),now=clock();
    await limit('validate',ip,120,60);
    const hash=digest('activation',token);
    const row=await one('SELECT l.expires,l.revoked FROM activations a JOIN licenses l ON l.id=a.license_id WHERE a.digest=$1',[hash]);
    if(!row||asNumber(row.revoked)||asNumber(row.expires)<=now)throw new HttpError(401,'Activation expired, revoked or invalid.');
    // Token validation stays read-only between the 60-second last-seen updates.
    await change('UPDATE activations SET last_seen=$1 WHERE digest=$2 AND last_seen<=$3',[now,hash,now-60]);
    return {expires:asNumber(row.expires),server_time:now};
  }
  return async(req,context={})=>{
    try {
      const url=new URL(req.url),path=url.pathname.replace(/\/$/,'')||'/',method=req.method,ip=trustedIp(context);
      if(path==='/health'&&method==='GET'){await rows('SELECT 1 FROM licenses LIMIT 1');return response({status:'ok',service:'IMRAN-IDM-activation'});}
      if(path==='/api/pricing'&&method==='GET')return response(await pricing(req));
      if(path==='/api/activate'&&method==='POST')return response(await activate(req,ip));
      if(path==='/api/validate'&&method==='POST')return response(await validate(req,ip));
      if(path==='/api/admin/login'&&method==='POST')return await login(req,ip);
      if(path==='/api/admin/session'&&method==='GET'){const s=await auth(req);return response({csrf:s.csrf,allow_short:allowShort});}
      if(path==='/api/admin/logout'&&method==='POST'){await auth(req,true);await change('DELETE FROM sessions WHERE digest=$1',[digest('session',getCookie(req))]);return response({ok:true},200,{'Set-Cookie':makeCookie('',0)});}
      if(path==='/api/admin/pricing'&&method==='GET'){await auth(req);return response(await settings());}
      if(path==='/api/admin/pricing'&&method==='PUT'){await auth(req,true);const data={plans:normalizePlans(await bodyJson(req))};await change("INSERT INTO storefront(key,value) VALUES('settings',$1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[JSON.stringify(data)]);return response(data);}
      if(path==='/api/admin/licenses'&&method==='POST')return response(await createLicense(req));
      if(path==='/api/admin/licenses'&&method==='GET'){
        await auth(req);
        const list=await rows('SELECT l.id,l.label,l.customer,l.created,l.expires,l.revoked,COUNT(a.digest) AS activations FROM licenses l LEFT JOIN activations a ON a.license_id=l.id GROUP BY l.id ORDER BY l.created DESC,l.id DESC');
        return response({licenses:list.map(l=>({...l,created:asNumber(l.created),expires:asNumber(l.expires),revoked:asNumber(l.revoked),activations:asNumber(l.activations),status:asNumber(l.revoked)?'Revoked':asNumber(l.expires)<=clock()?'Expired':'Active'}))});
      }
      const revoke=/^\/api\/admin\/licenses\/([a-f0-9]{16})\/revoke$/.exec(path);
      if(revoke&&method==='POST'){await auth(req,true);if(await change('UPDATE licenses SET revoked=1 WHERE id=$1',[revoke[1]])!==1)throw new HttpError(404,'Key not found.');return response({ok:true});}
      throw new HttpError(404,'Not found.');
    }catch(error){if(error instanceof HttpError)return response({detail:error.message},error.status);return response({detail:'Activation service temporarily unavailable.'},503);}
  };
}
