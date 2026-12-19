use crate::{EnrollmentError, TailscaleEnrollment};
use rex_client::server::TailscaleState;
use serde_json::{Value, json};

/// Validated parameters for first enrollment. The default has no overrides and
/// admits only the Tailscale account that enrolled the device.
#[derive(Default)]
pub struct TailscaleOptions {
    hostname: Option<String>,
    advertise_tags: Vec<String>,
    control_url: Option<String>,
    allow_tailnet_members: bool,
}

impl TailscaleOptions {
    /// Tagged devices have no owner. Require a separate, explicit decision
    /// to allow tailnet members, and never grant that access without tags.
    pub fn new(
        hostname: Option<&str>,
        advertise_tags: &[String],
        control_url: Option<&str>,
        allow_tailnet_members: bool,
    ) -> Result<Self, EnrollmentError> {
        if hostname.is_some_and(|name| !dns_label(name))
            || advertise_tags.len() > 32
            || advertise_tags.is_empty() == allow_tailnet_members
            || advertise_tags.iter().enumerate().any(|(index, tag)| {
                !valid_tag(tag)
                    || advertise_tags[..index]
                        .iter()
                        .any(|other| tag.eq_ignore_ascii_case(other))
            })
        {
            return Err(EnrollmentError::InvalidOptions);
        }
        Ok(Self {
            hostname: hostname.map(str::to_owned),
            advertise_tags: advertise_tags.to_owned(),
            control_url: control_url
                .map(|url| control_origin(url).ok_or(EnrollmentError::InvalidOptions))
                .transpose()?,
            allow_tailnet_members,
        })
    }

    pub(super) fn enable_args(&self) -> Value {
        let mut args = json!({"allow_tailnet_members": self.allow_tailnet_members});
        if let Some(name) = &self.hostname {
            args["hostname"] = json!(name);
        }
        if !self.advertise_tags.is_empty() {
            args["advertise_tags"] = json!(self.advertise_tags);
        }
        if let Some(url) = &self.control_url {
            args["control_url"] = json!(url);
        }
        args
    }

    pub(super) fn check_active(&self, node: &TailscaleEnrollment) -> Result<(), EnrollmentError> {
        if node.status.state != TailscaleState::Disabled {
            if self.hostname.is_some() || !self.advertise_tags.is_empty() {
                return Err(EnrollmentError::Conflict);
            }
            if let Some(url) = &self.control_url
                && node.control_url().and_then(control_origin).as_ref() != Some(url)
            {
                return Err(EnrollmentError::Conflict);
            }
        }
        Ok(())
    }
}

fn dns_label(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

fn valid_tag(tag: &str) -> bool {
    tag.strip_prefix("tag:").is_some_and(|name| {
        name.len() <= 63
            && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    })
}

// Accept only the HTTPS origin grammar supported by the host. In particular,
// do not parse and silently discard userinfo, paths, queries or fragments.
fn control_origin(value: &str) -> Option<String> {
    let raw = value.strip_prefix("https://")?;
    let authority = raw.strip_suffix('/').unwrap_or(raw);
    let (host, port) = match authority.split_once(':') {
        None => (authority, 443),
        Some((host, port))
            if (1..=5).contains(&port.len()) && port.bytes().all(|c| c.is_ascii_digit()) =>
        {
            (host, port.parse::<u16>().ok()?)
        }
        Some(_) => return None,
    };
    let (_, suffix) = host.rsplit_once('.')?;
    if port == 0
        || host.len() > 253
        || !host.split('.').all(dns_label)
        || !suffix.as_bytes().first()?.is_ascii_alphabetic()
    {
        return None;
    }
    let mut url = format!("https://{}", host.to_ascii_lowercase());
    if port != 443 {
        url.push_str(&format!(":{port}"));
    }
    Some(url)
}
