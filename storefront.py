"""Owner-controlled price plans and cached, estimated currency conversion."""
from __future__ import annotations
import json, re, time, threading, urllib.request
from decimal import Decimal, InvalidOperation
from typing import Optional
from pydantic import BaseModel, Field, field_validator

BASE = 'PKR'
TELEGRAM = 'dockworldwide'
WHATSAPP = '923114257759'
FX_URL = 'https://open.er-api.com/v6/latest/PKR'
DAY = 86400
MAX_STALE = 7 * DAY

class Plan(BaseModel):
    name: str = Field(min_length=1, max_length=45)
    days: int = Field(ge=1, le=3650)
    price: Optional[str] = Field(default=None, max_length=20)
    @field_validator('name')
    @classmethod
    def clean_name(cls, v):
        v = v.strip()
        if not v: raise ValueError('Enter a plan name.')
        return v
    @field_validator('price')
    @classmethod
    def check_price(cls, v):
        if v is None or v == '': return None
        if not re.fullmatch(r'\d{1,8}(?:\.\d{1,2})?', v):
            raise ValueError('Enter a PKR amount with at most two decimal places.')
        return str(Decimal(v).quantize(Decimal('0.01')))

class StoreSettings(BaseModel):
    plans: list[Plan] = Field(min_length=1, max_length=6)

DEFAULT = StoreSettings(plans=[
    Plan(name='Starter', days=30), Plan(name='Standard', days=90), Plan(name='Annual', days=365)
])

class Storefront:
    def __init__(self, service):
        self.service = service
        self.lock = threading.Lock()
        self.refreshing = False
        self.rates = {}
        self.as_of = 0
        self.next_update = 0
        self._read_cache()

    def _read_cache(self):
        with self.service.db() as c:
            row = c.execute("SELECT value FROM storefront WHERE key='fx'").fetchone()
        if row:
            try:
                data=json.loads(row['value'])
                with self.lock:
                    self.rates=data['rates'];self.as_of=data['as_of'];self.next_update=data['next_update']
            except (KeyError,ValueError,TypeError): pass

    def settings(self):
        with self.service.db() as c:
            r=c.execute("SELECT value FROM storefront WHERE key='settings'").fetchone()
        return StoreSettings.model_validate_json(r['value']) if r else DEFAULT.model_copy(deep=True)

    def save(self, settings):
        with self.service.db() as c:
            c.execute("INSERT INTO storefront VALUES ('settings',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (settings.model_dump_json(),))
        return settings

    def maybe_refresh(self):
        now=int(time.time())
        self._read_cache()
        with self.lock:
            if self.refreshing or (self.rates and now < self.next_update):
                return
            self.refreshing=True
        try:
            # Atomically lease the refresh across serverless instances.
            with self.service.db() as c:
                claimed=c.execute('UPDATE fx_refresh SET next_attempt=? WHERE id=1 AND next_attempt<=?',(now+3600,now)).rowcount
            if claimed:
                self._refresh()
            else:
                self._read_cache()
        finally:
            with self.lock:self.refreshing=False

    def _refresh(self):
        try:
            req=urllib.request.Request(FX_URL, headers={'User-Agent':'IMRAN-IDM-Storefront/1.0','Accept':'application/json'})
            with urllib.request.urlopen(req, timeout=5) as r:
                data=json.loads(r.read(65536))
            if data.get('result')!='success' or data.get('base_code')!=BASE: raise ValueError('Bad currency response')
            now=int(time.time()); as_of=int(data['time_last_update_unix']); next_update=int(data['time_next_update_unix'])
            if not now-MAX_STALE < as_of < now+3600 or next_update <= as_of: raise ValueError('Stale or invalid rate response')
            rates={}
            for k,v in data['rates'].items():
                if re.fullmatch(r'[A-Z]{3}',k):
                    try:
                        d=Decimal(str(v))
                        if d.is_finite() and 0 < d < 10**9: rates[k]=str(d)
                    except (InvalidOperation,ValueError): pass
            if len(rates)<30 or 'USD' not in rates: raise ValueError('Incomplete currency response')
            rates[BASE]='1'
            next_update=max(now+3600,min(next_update,now+DAY))
            cached={'rates':rates,'as_of':as_of,'next_update':next_update}
            with self.service.db() as c:
                c.execute("INSERT INTO storefront VALUES ('fx',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(cached),))
                c.execute('UPDATE fx_refresh SET next_attempt=? WHERE id=1',(next_update,))
            with self.lock:
                self.rates=rates;self.as_of=as_of;self.next_update=next_update
        except Exception:
            # A provider outage must never prevent the storefront or activation APIs from working.
            pass

    def quote(self, requested):
        settings=self.settings()
        active=[p for p in settings.plans if p.price is not None]
        if active: self.maybe_refresh()
        with self.lock:
            fresh=bool(self.rates) and int(time.time())-self.as_of < MAX_STALE
            rates=dict(self.rates) if fresh else {BASE:'1'}
            as_of=self.as_of if fresh else None
            refreshing=self.refreshing
        selected=requested if requested in rates else BASE
        # Return only converted product prices, never the provider's raw rate data.
        result=[]
        for p in active:
            value=Decimal(p.price)*Decimal(rates[selected])
            result.append({'name':p.name,'days':p.days,'base_price':p.price,'price':str(value.quantize(Decimal('0.0001')))})
        return {'base_currency':BASE,'currency':selected,'currencies':sorted(rates),
                'rate_date':as_of,'refreshing':refreshing,'plans':result,
                'telegram':TELEGRAM,'whatsapp':WHATSAPP}
