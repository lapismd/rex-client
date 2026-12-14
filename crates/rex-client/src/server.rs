//! Read-only server information for callers that do not mirror sessions.

use std::time::Duration;

use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};
use serde_json::json;

use crate::methods::ServerStatus;
use crate::{ClientInfo, ControlConnection, ControlOptions, ErrorCode, RexError, RexTransport};

const READ_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerInfo {
    pub negotiated_revision: u32,
    pub status: ServerRuntimeStatus,
    /// Older servers may implement status but omit the version method.
    pub version: Option<ServerVersion>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ServerRuntimeStatus {
    #[serde(flatten)]
    pub server: ServerStatus,
    pub started_at: Option<String>,
    /// Absent when the server does not report built-in Tailscale support.
    pub tailscale: Option<TailscaleStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ServerVersion {
    pub rex_version: String,
    #[serde(default)]
    pub api_revision: u32,
    #[serde(default)]
    pub api_min_revision: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TailscaleStatus {
    pub state: TailscaleState,
    pub allow_tailnet_members: bool,
    pub https: Option<TailscaleHttps>,
    /// Whether Rex reported a listener failure. The server's error text is discarded.
    #[serde(default, rename = "error", deserialize_with = "is_present")]
    pub https_failed: bool,
}

fn is_present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    Ok(Option::<IgnoredAny>::deserialize(deserializer)?.is_some())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TailscaleState {
    Disabled,
    Starting,
    NeedsLogin,
    NeedsMachineApproval,
    Running,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TailscaleHttps {
    pub state: HttpsState,
    url: Option<String>,
}

impl TailscaleHttps {
    /// The reported connection address once Rex's HTTPS listener is ready.
    pub fn address(&self) -> Option<&str> {
        if self.state == HttpsState::Available {
            self.url.as_deref().filter(|url| !url.is_empty())
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpsState {
    Pending,
    Available,
    #[serde(other)]
    Unknown,
}

/// Read status and version using a short-lived control connection of their own.
///
/// This neither attaches to sessions nor changes the server. Sign-in links
/// and account metadata are outside the returned read model.
pub async fn read_server_info(
    transport: &dyn RexTransport,
    client: ClientInfo,
) -> Result<ServerInfo, RexError> {
    let (control, _) = ControlConnection::connect(transport, ControlOptions::new(client)).await?;
    let info = tokio::time::timeout(READ_TIMEOUT, async {
        let status = control.call("server.status", &json!({})).await?.value;
        let version = match control.call("server.version", &json!({})).await {
            Ok(reply) => Some(reply.value),
            Err(error) if error.code() == Some(&ErrorCode::MethodNotFound) => None,
            Err(error) => return Err(error),
        };
        Ok(ServerInfo {
            negotiated_revision: control.info().api_revision,
            status,
            version,
        })
    })
    .await
    .unwrap_or(Err(RexError::Timeout("server information")));
    control.close().await;
    info
}
