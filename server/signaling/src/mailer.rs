use anyhow::{bail, Context, Result};
use lettre::address::Address;
use lettre::message::{header::ContentType, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::fmt;
use std::time::Duration;
use tracing::{info, warn};

#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct EmailMessage {
    pub to: String,
    pub subject: String,
    pub html: String,
    pub text: String,
}

impl fmt::Debug for EmailMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailMessage")
            .field("to", &self.to)
            .field("subject", &self.subject)
            .field("html", &"<redacted>")
            .field("text", &"<redacted>")
            .finish()
    }
}

#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: Mailbox,
    pub ehlo_domain: String,
    pub use_starttls: bool,
}

impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("from", &self.from.to_string())
            .field("ehlo_domain", &self.ehlo_domain)
            .field("use_starttls", &self.use_starttls)
            .finish()
    }
}

#[derive(Clone)]
pub enum Mailer {
    Disabled,
    Smtp(SmtpConfig),
    #[cfg(test)]
    Memory(Arc<Mutex<Vec<EmailMessage>>>),
}

pub fn parse_bare_email_address(raw: &str) -> Result<Address> {
    let trimmed = raw.trim();
    if trimmed.len() < 4 || trimmed.len() > 254 {
        bail!("email address length out of range");
    }
    if trimmed.bytes().any(|b| {
        b <= 0x20
            || b >= 0x7f
            || matches!(b, b'<' | b'>' | b',' | b';' | b'"' | b'\'' | b'\\')
    }) {
        bail!("email address contains disallowed characters");
    }
    let addr: Address = trimmed
        .parse()
        .with_context(|| "invalid bare email address")?;
    let domain = addr.domain();
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        bail!("email domain must be a valid FQDN");
    }
    Ok(addr)
}

pub fn select_smtp_starttls(port: u16, tls_mode_override: Option<&str>) -> bool {
    match tls_mode_override
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("starttls") => true,
        Some("implicit" | "smtps" | "tls") => false,
        _ => port == 587,
    }
}

impl Mailer {
    pub fn from_env() -> Self {
        let host = env_prefer("AGENTMEETING_SMTP_HOST", "AGENTCHAT_SMTP_HOST");
        let username = env_prefer("AGENTMEETING_SMTP_USER", "AGENTCHAT_SMTP_USER");
        let password = env_prefer("AGENTMEETING_SMTP_PASS", "AGENTCHAT_SMTP_PASS");
        let provider = env_prefer("AGENTMEETING_MAIL_PROVIDER", "AGENTCHAT_MAIL_PROVIDER")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| {
                if host.is_some() && username.is_some() && password.is_some() {
                    "smtp".to_string()
                } else {
                    "disabled".to_string()
                }
            });

        if provider != "smtp" {
            return Self::Disabled;
        }

        let (Some(host), Some(username), Some(password)) = (host, username, password) else {
            warn!(
                "AGENTMEETING_MAIL_PROVIDER=smtp but SMTP_HOST/SMTP_USER/SMTP_PASS is incomplete; falling back to disabled mailer"
            );
            return Self::Disabled;
        };

        let port = env_prefer("AGENTMEETING_SMTP_PORT", "AGENTCHAT_SMTP_PORT")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(465);

        // Port 465 uses implicit TLS (default for Tencent Exmail & Aliyun DirectMail);
        // port 587 uses STARTTLS unless explicitly overridden.
        let tls_mode = env_prefer("AGENTMEETING_SMTP_TLS_MODE", "AGENTCHAT_SMTP_TLS_MODE");
        let use_starttls = select_smtp_starttls(port, tls_mode.as_deref());

        let from_raw = env_prefer("AGENTMEETING_MAIL_FROM", "AGENTCHAT_MAIL_FROM")
            .unwrap_or_else(|| format!("AgentMeeting <{username}>"));
        let Ok(from_box) = from_raw.parse::<Mailbox>() else {
            warn!("Invalid AGENTMEETING_MAIL_FROM mailbox syntax; falling back to disabled mailer");
            return Self::Disabled;
        };
        let ehlo_domain = from_box.email.domain().to_string();

        Self::Smtp(SmtpConfig {
            host,
            port,
            username,
            password,
            from: from_box,
            ehlo_domain,
            use_starttls,
        })
    }

    #[cfg(test)]
    pub fn in_memory() -> (Self, Arc<Mutex<Vec<EmailMessage>>>) {
        let store = Arc::new(Mutex::new(Vec::new()));
        (Self::Memory(Arc::clone(&store)), store)
    }

    pub fn is_configured(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub async fn send(&self, msg: EmailMessage) -> Result<()> {
        // Strictly validate recipient as a bare email address (blocks RFC 5322 "Display <addr>" smuggling!).
        let to_addr = parse_bare_email_address(&msg.to)?;
        match self {
            Self::Disabled => {
                // Never log raw verification/reset tokens or message bodies!
                warn!(
                    subject = %msg.subject,
                    "SMTP mailer is disabled; skipped email delivery"
                );
                Ok(())
            }
            Self::Smtp(cfg) => {
                let to_box = Mailbox::new(None, to_addr);
                let email = Message::builder()
                    .from(cfg.from.clone())
                    .to(to_box)
                    .subject(&msg.subject)
                    .multipart(
                        MultiPart::alternative()
                            .singlepart(
                                SinglePart::builder()
                                    .header(ContentType::TEXT_PLAIN)
                                    .body(msg.text),
                            )
                            .singlepart(
                                SinglePart::builder()
                                    .header(ContentType::TEXT_HTML)
                                    .body(msg.html),
                            ),
                    )
                    .context("build SMTP MIME message")?;

                let creds = Credentials::new(cfg.username.clone(), cfg.password.clone());
                let builder = if cfg.use_starttls {
                    AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)
                        .context("create STARTTLS SMTP transport")?
                } else {
                    AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host)
                        .context("create implicit-TLS SMTP transport")?
                };
                let transport = builder
                    .port(cfg.port)
                    .hello_name(ClientId::Domain(cfg.ehlo_domain.clone()))
                    .credentials(creds)
                    .timeout(Some(Duration::from_secs(12)))
                    .build();

                transport.send(email).await.context("send email via SMTP")?;
                info!(
                    host = %cfg.host,
                    port = cfg.port,
                    subject = %msg.subject,
                    "Transactional email dispatched via SMTP"
                );
                Ok(())
            }
            #[cfg(test)]
            Self::Memory(store) => {
                store.lock().await.push(msg);
                Ok(())
            }
        }
    }
}

fn sanitize_single_line(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn build_verify_email_message(
    public_base_url: &str,
    to_email: &str,
    display_name: &str,
    raw_token: &str,
) -> EmailMessage {
    let verify_url = format!(
        "{}/verify-email?token={}",
        public_base_url.trim_end_matches('/'),
        raw_token
    );
    let clean_name = sanitize_single_line(display_name);
    let safe_name = crate::escape_html(&clean_name);
    let safe_url = crate::escape_html(&verify_url);

    let subject = "请验证你的 AgentMeeting 邮箱地址".to_string();
    let text = format!(
        "你好，{clean_name}：\n\n\
         欢迎使用 AgentMeeting！请点击以下链接完成邮箱验证（24 小时内有效）：\n\n\
         {verify_url}\n\n\
         如果这不是你本人的操作，请忽略此邮件。\n"
    );
    let html = format!(
        r#"<!doctype html><html lang="zh-CN"><body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0b0f17;color:#e6edf3;padding:32px 16px">
<div style="max-width:520px;margin:0 auto;background:#111827;border:1px solid #1f2937;border-radius:16px;padding:28px">
  <h2 style="margin:0 0 12px;color:#ffffff">验证你的 AgentMeeting 邮箱</h2>
  <p style="color:#cbd5e1;line-height:1.6">你好，{safe_name}：</p>
  <p style="color:#cbd5e1;line-height:1.6">请点击下方按钮完成邮箱验证，链接有效期 24 小时。</p>
  <p style="margin:24px 0">
    <a href="{safe_url}" style="display:inline-block;background:#10b981;color:#04130d;font-weight:600;text-decoration:none;padding:12px 22px;border-radius:10px">立即验证邮箱</a>
  </p>
  <p style="color:#94a3b8;font-size:12px;word-break:break-all">如果按钮无法点击，请复制以下链接到浏览器打开：{safe_url}</p>
  <p style="color:#64748b;font-size:12px;margin-top:20px">如非本人注册，请直接忽略本邮件。</p>
</div></body></html>"#
    );

    EmailMessage {
        to: to_email.to_string(),
        subject,
        html,
        text,
    }
}

pub fn build_reset_password_message(
    public_base_url: &str,
    to_email: &str,
    display_name: &str,
    raw_token: &str,
) -> EmailMessage {
    let reset_url = format!(
        "{}/reset-password?token={}",
        public_base_url.trim_end_matches('/'),
        raw_token
    );
    let clean_name = sanitize_single_line(display_name);
    let safe_name = crate::escape_html(&clean_name);
    let safe_url = crate::escape_html(&reset_url);

    let subject = "重置你的 AgentMeeting 登录密码".to_string();
    let text = format!(
        "你好，{clean_name}：\n\n\
         我们收到了重置你 AgentMeeting 账号密码的请求。请在 1 小时内打开以下链接设置新密码：\n\n\
         {reset_url}\n\n\
         重置成功后，所有已登录设备将自动退出登录。\n\
         如果这不是你本人的操作，请忽略此邮件。\n"
    );
    let html = format!(
        r#"<!doctype html><html lang="zh-CN"><body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#0b0f17;color:#e6edf3;padding:32px 16px">
<div style="max-width:520px;margin:0 auto;background:#111827;border:1px solid #1f2937;border-radius:16px;padding:28px">
  <h2 style="margin:0 0 12px;color:#ffffff">重置 AgentMeeting 密码</h2>
  <p style="color:#cbd5e1;line-height:1.6">你好，{safe_name}：</p>
  <p style="color:#cbd5e1;line-height:1.6">点击下方按钮设置新的登录密码（链接 1 小时内有效）。重置完成后将自动注销全部旧设备会话。</p>
  <p style="margin:24px 0">
    <a href="{safe_url}" style="display:inline-block;background:#10b981;color:#04130d;font-weight:600;text-decoration:none;padding:12px 22px;border-radius:10px">设置新密码</a>
  </p>
  <p style="color:#94a3b8;font-size:12px;word-break:break-all">如果按钮无法点击，请复制以下链接到浏览器打开：{safe_url}</p>
  <p style="color:#64748b;font-size:12px;margin-top:20px">如非本人操作，请直接忽略本邮件，你的原密码不会被修改。</p>
</div></body></html>"#
    );

    EmailMessage {
        to: to_email.to_string(),
        subject,
        html,
        text,
    }
}

fn env_prefer(primary: &str, legacy: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .or_else(|| std::env::var(legacy).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bare_email_blocks_rfc5322_display_name_smuggling() {
        assert!(parse_bare_email_address("alice@example.com").is_ok());
        assert!(parse_bare_email_address("alice+tag@sub.example.co.uk").is_ok());
        assert!(parse_bare_email_address("a1 <victim@example.com>").is_err());
        assert!(parse_bare_email_address("<victim@example.com>").is_err());
        assert!(parse_bare_email_address("alice@example.com, bob@example.com").is_err());
        assert!(parse_bare_email_address("alice@localhost").is_err());
        assert!(parse_bare_email_address("alice@example.com\r\nBcc: evil@x.com").is_err());
    }

    #[test]
    fn templates_escape_html_strip_crlf_and_redact_debug() {
        let msg = build_verify_email_message(
            "https://api.agentmeeting.panketech.com",
            "alice@example.com",
            "Alice\r\n<script>alert(1)</script>",
            "emv_secret_token_12345",
        );
        assert!(!msg.html.contains("<script>"));
        assert!(msg.html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(msg.text.starts_with("你好，Alice  <script>alert(1)</script>："));
        let dbg = format!("{msg:?}");
        assert!(!dbg.contains("emv_secret_token_12345"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn smtp_tls_mode_defaults_implicit_465_and_starttls_587() {
        assert!(!select_smtp_starttls(465, None));
        assert!(select_smtp_starttls(587, None));
        assert!(select_smtp_starttls(465, Some("starttls")));
        assert!(!select_smtp_starttls(587, Some("implicit")));
    }

    #[tokio::test]
    async fn mailer_send_rejects_non_bare_recipient_before_dispatch() {
        let (mailer, outbox) = Mailer::in_memory();
        let bad = EmailMessage {
            to: "Alias <victim@example.com>".to_string(),
            subject: "test".to_string(),
            html: "<p>hi</p>".to_string(),
            text: "hi".to_string(),
        };
        assert!(mailer.send(bad).await.is_err());
        assert!(outbox.lock().await.is_empty());
    }
}
