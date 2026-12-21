(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const selector = $('currency'), grid = $('price-grid'), status = $('price-status');
  const preferred = ['PKR','USD','EUR','GBP','AED','SAR','INR','CAD','AUD','CNY','JPY','TRY','BDT','SGD'];
  let selected='PKR', sequence=0, retry=0;
  try { selected=localStorage.getItem('imran-currency')||'PKR'; } catch {}
  function displayName(code) {
    try { return new Intl.DisplayNames(['en'], {type:'currency'}).of(code)||code; }
    catch { return code; }
  }
  function format(amount, code) {
    try { return new Intl.NumberFormat(undefined,{style:'currency',currency:code,currencyDisplay:'code'}).format(Number(amount)); }
    catch { return code+' '+amount; }
  }
  function el(tag, cls, text) {
    const x=document.createElement(tag);if(cls)x.className=cls;if(text!==undefined)x.textContent=text;return x;
  }
  function link(label, cls, url) {
    const x=el('a',cls,label);x.href=url;x.target='_blank';x.rel='noopener noreferrer';return x;
  }
  function render(data) {
    const codes=[...new Set(data.currencies)];
    codes.sort((a,b)=>(preferred.includes(a)?preferred.indexOf(a):100)-(preferred.includes(b)?preferred.indexOf(b):100)||a.localeCompare(b));
    selector.replaceChildren(...codes.map(code=>{const o=el('option','',code+' — '+displayName(code));o.value=code;return o;}));
    selector.value=data.currency;selector.disabled=codes.length<2;
    grid.replaceChildren();
    if(!data.plans.length) {
      grid.append(el('div','empty-pricing','License pricing will be published here. Contact us for availability.'));
      status.textContent='';
      return;
    }
    for(const plan of data.plans) {
      const card=el('article','price-card');
      const original=format(plan.base_price,data.base_currency);
      const price=format(plan.price,data.currency);
      const quote='Hello, I am interested in the IMRAN IDM '+plan.name+' plan ('+plan.days+' days) at '+original+'. Please confirm availability and payment details.';
      card.append(el('h3','',plan.name),el('p','duration',plan.days+' days of activation'),el('div','price-value',price),el('p','price-original',data.currency===data.base_currency?'Price set by administrator':'Estimated · '+original+' base price'));
      card.append(link('Ask on WhatsApp','btn btn-primary','https://wa.me/'+data.whatsapp+'?text='+encodeURIComponent(quote)),link('Ask on Telegram','telegram-order','https://t.me/'+data.telegram));
      grid.append(card);
    }
    if(data.rate_date) {
      const date=new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeZone:'UTC'}).format(new Date(data.rate_date*1000));
      status.textContent='Exchange rate data: '+date+'.';
    } else {
      status.textContent=data.refreshing?'Loading currency conversion rates…':'International rates are temporarily unavailable. Prices are shown in PKR.';
    }
  }
  async function load(code) {
    const id=++sequence;
    try {
      const response=await fetch('/api/pricing?currency='+encodeURIComponent(code),{cache:'no-store'});
      if(!response.ok)throw Error('Pricing unavailable');
      const data=await response.json();if(id!==sequence)return;
      render(data);
      if(data.refreshing&&retry<4) { retry++;setTimeout(()=>{if(id===sequence)load(code)},2000); }
    } catch {
      if(id!==sequence)return;
      if(!grid.querySelector('.price-card'))grid.replaceChildren(el('div','empty-pricing','Pricing is temporarily unavailable. Please contact us.'));
      status.textContent='Could not refresh prices. Try again later.';
    }
  }
  selector.addEventListener('change',()=>{selected=selector.value;retry=0;try{localStorage.setItem('imran-currency',selected)}catch{}load(selected)});
  load(/^[A-Z]{3}$/.test(selected)?selected:'PKR');
})();
