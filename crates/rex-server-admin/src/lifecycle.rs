use crate::LocalServerAdmin;
use rex_client::{ClientInfo, ControlConnection, ControlOptions, ErrorCode, RexError};
use serde::{Deserialize, de::IgnoredAny};
use serde_json::json;
use std::{io, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopMode {
    /// Refuse to stop if Rex has sessions or another connected client.
    IdleOnly,
    /// The operator explicitly confirmed ending the server's running programs.
    Confirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StopError {
    #[error("Rex Stop is unavailable on this connection")]
    AccessDenied,
    #[error("The Rex Server instance has changed")]
    InstanceChanged,
    #[error("Rex Server still has sessions or connected clients")]
    Busy,
    #[error("This Rex Server does not support the requested Stop operation")]
    Unsupported,
    #[error("Rex Server did not acknowledge Stop in time")]
    Timeout,
    #[error("Rex Server could not complete Stop")]
    Unavailable,
}

impl From<RexError> for StopError {
    fn from(error: RexError) -> Self {
        match error {
            RexError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                Self::AccessDenied
            }
            RexError::Server(error) if error.status == 403 => Self::AccessDenied,
            RexError::Server(error) => match error.code {
                ErrorCode::MethodNotFound | ErrorCode::NotSupported | ErrorCode::RevisionTooLow => {
                    Self::Unsupported
                }
                ErrorCode::Conflict => Self::Busy,
                ErrorCode::Timeout => Self::Timeout,
                _ => Self::Unavailable,
            },
            RexError::Timeout(_) => Self::Timeout,
            _ => Self::Unavailable,
        }
    }
}

#[derive(Deserialize)]
struct Instance {
    instance_id: String,
}

impl LocalServerAdmin<'_> {
    /// Stop the instance the caller observed earlier. The status check and
    /// Stop use one verified connection. `still_admitted` runs after status
    /// returns so a revoked caller cannot rely on its original permission.
    pub async fn stop(
        &self,
        client: ClientInfo,
        expected_instance: &str,
        mode: StopMode,
        still_admitted: impl FnOnce() -> bool,
    ) -> Result<(), StopError> {
        if expected_instance.trim().is_empty() {
            return Err(StopError::InstanceChanged);
        }
        let (control, _) = ControlConnection::connect(&self.socket, ControlOptions::new(client))
            .await
            .map_err(StopError::from)?;
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let current = control
                .call::<_, Instance>("server.status", &json!({}))
                .await?;
            if current.value.instance_id != expected_instance {
                return Err(StopError::InstanceChanged);
            }
            if !still_admitted() {
                return Err(StopError::AccessDenied);
            }
            control
                .call::<_, IgnoredAny>(
                    "server.stop",
                    &json!({"if_idle": mode == StopMode::IdleOnly}),
                )
                .await?;
            Ok(())
        })
        .await
        .unwrap_or(Err(StopError::Timeout));
        control.close().await;
        result
    }
}
