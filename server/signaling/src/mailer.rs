use anyhow::{Context, Result};
use lettre::message::{header::ContentType, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use std::time::Duration;
use tracing::{info, warn};

#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct EmailMessage {
    pub to: String,
    pub subject: String,
    pub html: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub from: String,
    pub use_starttls: bool,
}

#[derive(Clone)]
pub enum Mailer {
    Disabled,
    Smtp(SmtpConfig),
    #[cfg(test)]
    Memory(Arc<Mutex<Vec<EmailMessage>>>),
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
        let use_starttls = match env_prefer("AGENTMEETING_SMTP_TLS_MODE", "AGENTCHAT_SMTP_TLS_MODE")
            .map(|s| s.to_ascii_lowercase())
            .as_deref()
        {
            Some("starttls") => true,
            Some("implicit" | "smtps" | "tls") => false,
            _ => port == 587,
        };

        let from = env_prefer("AGENTMEETING_MAIL_FROM", "AGENTCHAT_MAIL_FROM")
            .unwrap_or_else(|| format!("AgentMeeting <{username}>"));

        Self::Smtp(SmtpConfig {
            host,
            port,
            username,
            password,
            from,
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
                let from_box: Mailbox = cfg
                    .from
                    .parse()
                    .with_context(|| "invalid AGENTMEETING_MAIL_FROM address")?;
                let to_box: Mailbox = msg
                    .to
                    .parse()
                    .with_context(|| "invalid recipient email address")?;

                let email = Message::builder()
                    .from(from_box)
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
