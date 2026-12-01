//! Service-only workspace port. This record must never be serialized into UI/Binder snapshots.
use crate::{AppCore, HubError};
use zeroize::Zeroizing;

#[derive(uniffi::Record)]
pub struct WorkspaceRequest {
    pub request_id: u64,
    pub url: String,
    pub method: String,
    pub bearer: Option<String>,
    pub body: Vec<u8>,
    pub content_type: String,
    pub stream: bool,
    pub max_response_bytes: u32,
    pub certificate_pin: Option<String>,
    pub trust_unverified_certificate: bool,
}
#[derive(uniffi::Record)]
pub struct WorkspaceStep {
    pub request: Option<WorkspaceRequest>,
    pub data: Vec<u8>,
}
impl From<loft_core::WorkspaceStep> for WorkspaceStep {
    fn from(step: loft_core::WorkspaceStep) -> Self {
        Self {
            data: step.data,
            request: step.request.map(|r| WorkspaceRequest {
                request_id: r.request_id,
                url: r.url,
                method: r.method,
                bearer: r.bearer,
                body: r.body,
                content_type: r.content_type,
                stream: r.stream,
                max_response_bytes: r.max_response_bytes,
                certificate_pin: r.certificate_pin,
                trust_unverified_certificate: r.trust_unverified_certificate,
            }),
        }
    }
}
#[uniffi::export]
impl AppCore {
    pub fn workspace_begin(
        &self,
        input: String,
        attachment: Vec<u8>,
    ) -> Result<WorkspaceStep, HubError> {
        let input = Zeroizing::new(input);
        let attachment = Zeroizing::new(attachment);
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state.workspace_begin(input.as_bytes(), &attachment)?.into())
    }
    pub fn workspace_feed(
        &self,
        id: u64,
        status: u32,
        media: String,
        bytes: Vec<u8>,
        eof: bool,
    ) -> Result<WorkspaceStep, HubError> {
        let bytes = Zeroizing::new(bytes);
        let mut state = self.state.lock().map_err(|_| HubError::StateUnavailable)?;
        Ok(state
            .workspace_feed(id, status, &media, &bytes, eof)?
            .into())
    }
    pub fn workspace_cancel(&self) -> Result<(), HubError> {
        self.state
            .lock()
            .map_err(|_| HubError::StateUnavailable)?
            .workspace_cancel();
        Ok(())
    }
}
