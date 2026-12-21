import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {createHandler} from '../lib/activation.mjs';

const schema=readFileSync(new URL('../database/migrations/20261221000000_activation_and_pricing.sql',import.meta.url),'utf8');
const secret='local-test-secret-only-not-for-production-1234567';
const password='local-test-password-do-not-deploy';
function fixture({short=false}={}){
  const db=new DatabaseSync(':memory:');db.exec(schema);
  let clock=Math.floor(Date.UTC(2027,0,1)/1000);
  // Adapter changes only parameter placeholders. SQL statements run against SQLite
  // for executable local tests; real Postgres must be verified on Netlify.
  const query=async(sql,params=[])=>{
    const args=[];const q=sql.replace(/\$(\d+)/g,(_,i)=>{args.push(params[Number(i)-1]);return '?';});
    const st=db.prepare(q);
    if(/^SELECT/i.test(q)||/RETURNING/i.test(q)){const rows=st.all(...args);return {rows,rowCount:rows.length};}
    return {rows:[],rowCount:Number(st.run(...args).changes)};
  };
  const fetcher=async()=>new Response(JSON.stringify({
    result:'success',base_code:'PKR',time_last_update_unix:clock,time_next_update_unix:clock+86400,
    rates:Object.fromEntries(['PKR','USD','EUR','GBP','AED','SAR','INR','CAD','AUD','JPY','CNY','CHF','NOK','SEK','DKK','PLN','TRY','BDT','SGD','NZD','MXN','BRL','KWD','QAR','OMR','BHD','IDR','MYR','THB','KRW','ZAR'].map(code=>[code,code==='PKR'?1:code==='USD'?0.004:0.003]))
  }),{status:200,headers:{'Content-Type':'application/json'}});
  const make=()=>createHandler({query,secret,password,allowShort:short,clock:()=>clock,fetcher});
  const handle=make();
  async function req(path,method='GET',body,headers={},handler=handle){
    const res=await handler(new Request('https://test.invalid'+path,{method,headers:{...headers,...(body===undefined?{}:{'content-type':'application/json'})},body:body===undefined?undefined:JSON.stringify(body)}),{ip:'192.0.2.10'});
    return {res,data:await res.json()};
  }
  async function signIn(){
    const a=await req('/api/admin/login','POST',{password});assert.equal(a.res.status,200);
    return {cookie:a.res.headers.get('set-cookie').split(';')[0],'x-csrf-token':a.data.csrf};
  }
  return {db,req,signIn,make,advance:n=>{clock+=n},close:()=>db.close()};
}
test('health, authorization, CSRF, cookie protection and logout',async()=>{
  const f=fixture();try{
    assert.equal((await f.req('/health')).data.status,'ok');
    assert.equal((await f.req('/api/admin/licenses')).res.status,401);
    const wrong=await f.req('/api/admin/login','POST',{password:'wrong'});assert.equal(wrong.res.status,401);
    const logged=await f.req('/api/admin/login','POST',{password});const cookie=logged.res.headers.get('set-cookie');
    assert.match(cookie,/Secure; HttpOnly; SameSite=Strict/);
    const headers={cookie:cookie.split(';')[0],'x-csrf-token':logged.data.csrf};
    assert.equal((await f.req('/api/admin/licenses','POST',{expiry_date:'2027-01-31'},{cookie:headers.cookie})).res.status,403);
    assert.equal((await f.req('/api/admin/session','GET',undefined,headers)).res.status,200);
    assert.equal((await f.req('/api/admin/logout','POST',undefined,headers)).res.status,200);
    assert.equal((await f.req('/api/admin/session','GET',undefined,headers)).res.status,401);
  }finally{f.close();}
});
test('strong key generation, persistent activation, validation, revocation',async()=>{
  const f=fixture();try{
    const h=await f.signIn();
    const key=(await f.req('/api/admin/licenses','POST',{expiry_date:'2027-01-31',customer:'Test',short:false},h)).data;
    assert.match(key.key,/^IMRAN-IDM-(?:[A-HJ-NP-Z2-9]{4}-){3}[A-HJ-NP-Z2-9]{4}$/);
    assert.equal((await f.req('/api/activate','POST',{key:'IMRAN-IDM-BAD0'})).res.status,401);
    const activated=await f.req('/api/activate','POST',{key:key.key});assert.equal(activated.res.status,200);
    const {token}=activated.data;
    const instance=f.make();assert.equal((await f.req('/api/validate','POST',{token},{},instance)).res.status,200);
    const list=await f.req('/api/admin/licenses','GET',undefined,h);
    assert.equal(list.data.licenses[0].activations,1);assert(!JSON.stringify(list.data).includes(key.key));
    assert.equal((await f.req('/api/admin/licenses/'+key.id+'/revoke','POST',undefined,h)).res.status,200);
    assert.equal((await f.req('/api/validate','POST',{token})).res.status,401);
  }finally{f.close();}
});
test('expiry and short key policy',async()=>{
  const f=fixture();try{
    const h=await f.signIn();
    assert.equal((await f.req('/api/admin/licenses','POST',{expiry_date:'2027-02-31'},h)).res.status,400);
    assert.equal((await f.req('/api/admin/licenses','POST',{expiry_date:'2027-01-02',short:true},h)).res.status,400);
    const key=(await f.req('/api/admin/licenses','POST',{expiry_date:'2027-01-02'},h)).data.key;
    const a=await f.req('/api/activate','POST',{key});assert.equal(a.res.status,200);
    f.advance(3*86400);assert.equal((await f.req('/api/validate','POST',{token:a.data.token})).res.status,401);
  }finally{f.close();}
  const s=fixture({short:true});try{
    const h=await s.signIn();const a=await s.req('/api/admin/licenses','POST',{expiry_date:'2027-01-02',short:true},h);
    assert.match(a.data.key,/^IMRAN-IDM-[A-HJ-NP-Z2-9]{4}$/);
  }finally{s.close();}
});
test('pricing requires admin, persists across instances, converts with cached supported rates',async()=>{
 const f=fixture();try{
   assert.equal((await f.req('/api/pricing')).data.plans.length,0);
   const plans={plans:[{name:'Monthly',days:30,price:'1000.00'},{name:'Hidden',days:90,price:null}]};
   assert.equal((await f.req('/api/admin/pricing','PUT',plans)).res.status,401);
   const h=await f.signIn();assert.equal((await f.req('/api/admin/pricing','PUT',plans,h)).res.status,200);
   const quote=await f.req('/api/pricing?currency=USD','GET',undefined,{},f.make());
   assert.equal(quote.data.currency,'USD');assert.equal(quote.data.plans.length,1);assert.equal(quote.data.plans[0].price,'4.0000');
   assert.equal(quote.data.whatsapp,'923114257759');assert.equal(quote.data.telegram,'dockworldwide');assert(!('rates'in quote.data));
   assert.equal((await f.req('/api/pricing?currency=ZZZ')).data.currency,'PKR');
   assert.equal((await f.req('/api/admin/pricing','PUT',{plans:[{name:'Bad',days:30,price:'-5'}]},h)).res.status,422);
 }finally{f.close();}
});
test('rate limit shared across function instances',async()=>{
 const f=fixture();try{
   for(let i=0;i<5;i++)assert.equal((await f.req('/api/admin/login','POST',{password:'wrong'},{},f.make())).res.status,401);
   assert.equal((await f.req('/api/admin/login','POST',{password})).res.status,429);
 }finally{f.close();}
});
