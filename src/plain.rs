// Optional migration behavior for clients sending cleartext to a TLS port.
use crate::{model::Listener, site::SITE};
use async_trait::async_trait;
use pingora::{listeners::PreTlsProcess, protocols::l4::stream::Stream, Error, ErrorType, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub struct Redirect(pub &'static Listener);
#[async_trait]
impl PreTlsProcess for Redirect {
    async fn process(&self, s: &mut Stream) -> Result<()> {
        let done = || Error::new(ErrorType::ConnectionClosed);
        let mut first = [0u8; 1];
        tokio::time::timeout(std::time::Duration::from_secs(5), s.read_exact(&mut first))
            .await
            .map_err(|_| done())?
            .map_err(|_| done())?;
        if !first[0].is_ascii_uppercase() {
            s.rewind(&first);
            return Ok(());
        }
        let response=tokio::time::timeout(std::time::Duration::from_secs(5),async {
      let mut data=vec![first[0]];
      loop{
        let mut hdrs=[httparse::EMPTY_HEADER;100];let mut req=httparse::Request::new(&mut hdrs);
        match req.parse(&data){
          Ok(httparse::Status::Complete(_))=>{
             let mut names=req.headers.iter().filter(|h|h.name.eq_ignore_ascii_case("host"));
             let authority=std::str::from_utf8(names.next()?.value).ok()?.parse::<http::uri::Authority>().ok()?;
             if names.next().is_some()||authority.as_str().contains('@'){return None}
             let h=SITE.hosts.iter().find(|h|h.listeners.contains(&self.0.name)&&(h.name.eq_ignore_ascii_case(authority.host())||h.aliases.iter().any(|v|v.eq_ignore_ascii_case(authority.host()))))?;
             let target=req.path?;
             if !target.starts_with('/')||target.starts_with("//")||target.contains('\\')||target.bytes().any(|b|!(0x21..=0x7e).contains(&b)){return None}
             return Some(format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {}{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",h.origin,target));
          }
          Err(_)=>return None,Ok(httparse::Status::Partial)=>()
        }
        if data.len()>=32768{return None}
        let mut buf=[0u8;2048];let n=s.read(&mut buf).await.ok()?;if n==0{return None}data.extend_from_slice(&buf[..n]);
      }
   }).await.ok().flatten().unwrap_or_else(||"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into());
        let _ = s.write_all(response.as_bytes()).await;
        let _ = s.flush().await;
        let _ = s.shutdown().await;
        Err(done())
    }
}
