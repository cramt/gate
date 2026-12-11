use std::time::Duration;
pub type Text = &'static str;
#[derive(Debug)]
pub struct Listener {
    pub name: Text,
    pub binds: &'static [Text],
    pub https: bool,
    pub http3: bool,
    pub redirect_plain: bool,
    pub compression: u32,
}
#[derive(Debug)]
pub struct Certificate {
    pub chain: Text,
    pub key: Text,
    pub roots: Text,
}
#[derive(Debug)]
pub struct Host {
    pub name: Text,
    pub origin: Text,
    pub listeners: &'static [Text],
    pub aliases: &'static [Text],
    pub certificate: Option<Certificate>,
    pub redirect_http: bool,
    pub redirect_unsafe: bool,
    pub redirect_status: u16,
    pub routes: &'static [Route],
}
#[derive(Debug)]
pub struct Route {
    pub pattern: bool,
    pub rewrite: Text,
    pub redirect: Text,
    pub redirstatus: u16,
    pub root: Text,
    pub relative: Text,
    pub download_name: Text,
    pub signed: Text,
    pub nginx_key: bool,
    pub pass_authorization: bool,
    pub drop_headers: &'static [Text],
    pub origin_up: Text,
    pub networks: &'static [Text],
    pub exclude: &'static [Text],
    pub req_headers: &'static [(Text, Text)],
    pub res_headers: &'static [(Text, Text)],
    pub cross: bool,
    pub origin_policy: Text,
    pub max_body: u64,
    pub strict_cookies: bool,
    pub path: Text,
    pub exact: bool,
    pub upstream: Text,
    pub status: u16,
    pub strip: bool,
    pub websocket: bool,
    pub policy: Text,
    pub api: bool,
}
#[derive(Debug)]
pub enum Endpoint {
    Tcp(Text, u16),
    Unix(Text),
}
#[derive(Debug)]
pub struct Pool {
    pub name: Text,
    pub endpoints: &'static [Endpoint],
    pub sni: Text,
    pub ca: Text,
    pub authority: Text,
    pub connect: u64,
    pub idle: u64,
    pub ws_idle: u64,
}
#[derive(Debug)]
pub struct Provider {
    pub name: Text,
    pub issuer: Text,
    pub client: Text,
    pub credential: Text,
    pub scopes: &'static [Text],
    pub groups_claim: Text,
    pub signing_algorithm: Text,
    pub callback_origin: Text,
    pub callback_path: Text,
}
#[derive(Debug)]
pub struct Policy {
    pub name: Text,
    pub provider: Text,
    pub groups: &'static [Text],
    pub check: Text,
    pub socket: Text,
    pub login: Text,
    pub legacy: bool,
    pub user_from_subject: bool,
    pub email_from_username: bool,
    pub identity: bool,
}
pub struct Site {
    pub listeners: &'static [Listener],
    pub hosts: &'static [Host],
    pub pools: &'static [Pool],
    pub providers: &'static [Provider],
    pub policies: &'static [Policy],
}
impl Pool {
    pub fn timeout(&self, ws: bool) -> Duration {
        Duration::from_secs(if ws { self.ws_idle } else { self.idle })
    }
}
