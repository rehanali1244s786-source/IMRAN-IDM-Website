//! IMRAN IDM activation UI and server checks for the official Windows edition.
//! GPL-3.0-or-later; this client code is modifiable. The server secret never ships in the app.
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::mpsc, time::{Duration, Instant}};

const SERVER: Option<&str> = option_env!("IMRAN_ACTIVATION_URL");
const RECHECK: Duration = Duration::from_secs(30);
const ONLINE_LEASE: Duration = Duration::from_secs(120);
#[derive(Clone, Deserialize, Serialize)]
struct Saved { token: String }
#[derive(Deserialize)]
struct Answer { token: Option<String>, expires: u64, server_time: u64 }
#[derive(Clone)]
enum Check { Activate(String), Validate(String) }
enum Failure { Invalid, Network(String) }
fn enabled() -> bool { cfg!(windows) && !cfg!(test) && !crate::offscreen() }
fn path() -> Option<PathBuf> { mdm_ipc::data_dir().map(|p| p.join("imran-activation.json")) }
fn read_saved() -> Option<Saved> { serde_json::from_slice(&std::fs::read(path()?).ok()?).ok() }
fn save_token(token: &str) -> bool {
    let Some(path)=path() else { return false };
    let Some(parent)=path.parent() else { return false };
    let Ok(data)=serde_json::to_vec(&Saved{token:token.to_owned()}) else { return false };
    mdm_ipc::private_dir(parent).is_ok() && mdm_ipc::private_write(&path,&data).is_ok()
}
fn forget() { if let Some(path)=path() { let _=std::fs::remove_file(path); } }
fn endpoint(action: &str) -> Result<String,Failure> {
    let base=SERVER.ok_or_else(||Failure::Network("Activation server not configured in this build.".into()))?;
    let parsed=url::Url::parse(base).map_err(|_|Failure::Network("Invalid activation server URL.".into()))?;
    let loopback=parsed.host_str()==Some("127.0.0.1") || parsed.host_str()==Some("localhost");
    if !(parsed.scheme()=="https" || (cfg!(debug_assertions) && parsed.scheme()=="http" && loopback)) || !parsed.username().is_empty() || parsed.password().is_some() || parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(Failure::Network("Activation server requires HTTPS.".into()));
    }
    Ok(format!("{}/api/{action}",base.trim_end_matches('/')))
}
fn request(check: Check) -> Result<Answer,Failure> {
    let (action,body)=match check { Check::Activate(key)=>("activate",serde_json::json!({"key":key})), Check::Validate(token)=>("validate",serde_json::json!({"token":token})) };
    let url=endpoint(action)?;
    let rt=tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|_|Failure::Network("Could not start activation check.".into()))?;
    rt.block_on(async move {
        let client=reqwest::Client::builder().timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none()).build().map_err(|_|Failure::Network("Could not initialize activation connection.".into()))?;
        let res=client.post(url).json(&body).send().await.map_err(|_|Failure::Network("Activation server unavailable. Check your internet connection.".into()))?;
        if res.status()==reqwest::StatusCode::UNAUTHORIZED { return Err(Failure::Invalid); }
        if !res.status().is_success() { return Err(Failure::Network("Activation server temporarily unavailable. Try again.".into())); }
        let reply:Answer=res.json().await.map_err(|_|Failure::Network("Invalid activation server response.".into()))?;
        if reply.expires<=reply.server_time {return Err(Failure::Invalid)};
        Ok(reply)
    })
}
/// CLI/headless entry checks the same saved activation token before any download command.
pub fn cached_valid_blocking() -> bool { !enabled() || read_saved().is_some_and(|s| request(Check::Validate(s.token)).is_ok()) }

pub struct Activation {
    token: Option<String>, key: String, valid_until: Option<Instant>, checked: Option<Instant>, next_check: Instant,
    pending: Option<mpsc::Receiver<Result<Answer,Failure>>>, status:String, store_warning:bool,
}
impl Default for Activation {
    fn default()->Self { Self{token: if enabled(){read_saved().map(|s|s.token)}else{None}, key:String::new(), valid_until:None, checked:None,next_check:Instant::now(),pending:None,status:String::new(),store_warning:false} }
}
impl Activation {
    pub fn ready(&self)->bool { !enabled() || self.valid_until.is_some_and(|t|t>Instant::now()) && self.checked.is_some_and(|t|t.elapsed()<ONLINE_LEASE) }
    fn launch(&mut self, check:Check, ctx:&egui::Context) {
        if self.pending.is_some(){return}
        let (tx,rx)=mpsc::channel(); let ctx=ctx.clone(); self.pending=Some(rx);
        std::thread::spawn(move || { let _=tx.send(request(check));ctx.request_repaint(); });
    }
    pub fn poll(&mut self,ctx:&egui::Context) {
        if !enabled(){return}
        let response=self.pending.as_ref().and_then(|r|match r.try_recv(){Ok(r)=>Some(r),Err(mpsc::TryRecvError::Disconnected)=>Some(Err(Failure::Network("Activation check interrupted. Retry.".into()))),Err(mpsc::TryRecvError::Empty)=>None});
        if let Some(response)=response {
            self.pending=None;self.next_check=Instant::now()+RECHECK;
            match response {
                Ok(a)=>{
                    if let Some(token)=a.token { self.store_warning=!save_token(&token); self.token=Some(token); }
                    self.valid_until=Instant::now().checked_add(Duration::from_secs(a.expires-a.server_time));self.checked=Some(Instant::now()); self.status.clear();self.key.clear();
                }
                Err(Failure::Invalid)=>{self.valid_until=None;self.checked=None;self.token=None;forget();self.status="Activation key is invalid, expired or revoked. Enter a valid key.".into();}
                Err(Failure::Network(msg))=>{self.status=msg;}
            }
        }
        if self.valid_until.is_some_and(|t|t<=Instant::now()) {
            self.valid_until=None;self.checked=None;self.token=None;forget();self.status="Your activation expired. Enter a new key.".into();
        }
        if self.pending.is_none() && Instant::now()>=self.next_check {
            if let Some(token)=self.token.clone(){self.launch(Check::Validate(token),ctx);}
        }
        ctx.request_repaint_after(if self.pending.is_some(){Duration::from_millis(150)}else{Duration::from_secs(1)});
    }
    pub fn ui(&mut self,ui:&mut egui::Ui) {
        let ctx=ui.ctx().clone();
        ui.vertical_centered(|ui|{
            ui.add_space(36.0);ui.heading("IMRAN IDM Activation");ui.label("Enter your activation key to access this official build.");ui.add_space(12.0);
            if self.pending.is_some(){ui.spinner();ui.label("Checking activation…");}
            if !self.status.is_empty(){ui.label(&self.status);}
            if self.token.is_some() {
                ui.label("Saved activation will be checked automatically. No new key is required unless it expires or is revoked.");
                if ui.add_enabled(self.pending.is_none(),egui::Button::new("Retry connection")).clicked(){if let Some(token)=self.token.clone(){self.launch(Check::Validate(token),&ctx);}}
                if ui.add_enabled(self.pending.is_none(),egui::Button::new("Use a different key")).clicked(){ self.token=None;self.valid_until=None;self.checked=None;forget();self.status.clear(); }
            } else {
                let enter=ui.add_enabled(self.pending.is_none(),egui::TextEdit::singleline(&mut self.key).hint_text("IMRAN-IDM-XXXX").desired_width(310.0));
                let submit=ui.add_enabled(self.pending.is_none()&&!self.key.trim().is_empty(),egui::Button::new("Activate")).clicked() || (enter.lost_focus()&&ui.input(|i|i.key_pressed(egui::Key::Enter)));
                if submit && self.pending.is_none()&&!self.key.trim().is_empty(){self.launch(Check::Activate(self.key.trim().to_ascii_uppercase()),&ctx);}
            }
            if self.store_warning{ui.label("Could not save activation locally; next launch may require the key again.");}
            ui.add_space(10.0);ui.label("Internet connection required for verification.");
        });
    }
}
