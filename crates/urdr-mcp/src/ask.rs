//! Asking the user for a sensitive key (mcp.md, "Sensitive keys"): a form
//! inside the `tools/call` up to protocol 2025-11-25, an
//! `InputRequiredResult` the client answers by calling again from
//! 2026-07-28. The value never reaches a result or a log; it becomes a
//! token in the app.

use std::time::{Duration, Instant};

use rmcp::RoleServer;
use rmcp::model::{
    ElicitRequest, ElicitRequestParams, ElicitResult, ElicitationAction, InputRequest,
    InputRequests, InputRequiredResult, InputResponses,
};
use rmcp::serde_json::{self, json};
use rmcp::service::RequestContext;
use urdr_app::AppError;

/// How long an `InputRequiredResult` waits for its answer.
const TTL: Duration = Duration::from_secs(600);
/// Key requests a session may have open at once.
const MAX_OPEN: usize = 16;
/// The name of the one answer in a key request.
const ANSWER: &str = "key";

/// Key requests sent as `InputRequiredResult` and not answered yet. The
/// client echoes `requestState`, which is untrusted, so it carries only a
/// nonce; the profile it was asked for stays here. A nonce proves the
/// answer belongs to a request urdr sent, not that a person gave it.
#[derive(Default)]
pub(crate) struct Pending {
    open: Vec<(String, String, Instant)>,
}

impl Pending {
    fn issue(&mut self, profile: &str) -> Result<String, AppError> {
        self.open.retain(|(_, _, at)| at.elapsed() < TTL);
        if self.open.len() >= MAX_OPEN {
            return Err(AppError::Call {
                reason: "too many key requests are open; answer one or wait ten minutes",
            });
        }
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).map_err(|_| AppError::Call {
            reason: "no random bytes for a key request",
        })?;
        let nonce: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        self.open
            .push((nonce.clone(), profile.to_string(), Instant::now()));
        Ok(nonce)
    }

    /// The request `nonce` stands for, once: for `profile` and in time.
    fn take(&mut self, nonce: &str, profile: &str) -> Result<(), AppError> {
        self.open.retain(|(_, _, at)| at.elapsed() < TTL);
        let i = self
            .open
            .iter()
            .position(|(n, _, _)| n == nonce)
            .ok_or(AppError::Call {
                reason: "the key request expired; call timeline again",
            })?;
        let (_, asked, _) = self.open.remove(i);
        if asked != profile {
            return Err(AppError::Call {
                reason: "the answer belongs to a key request for another profile; call timeline again",
            });
        }
        Ok(())
    }
}

/// What asking gave: the user's value, or a request the client answers by
/// calling again.
pub(crate) enum Asked {
    Value(String),
    Input(InputRequiredResult),
}

/// Asks for the key of `profile`, whose category is `category`, in the
/// form the call's protocol allows.
pub(crate) async fn ask(
    pending: &std::sync::Mutex<Pending>,
    profile: &str,
    category: &str,
    context: &RequestContext<RoleServer>,
    state: Option<String>,
    responses: Option<InputResponses>,
) -> Result<Asked, AppError> {
    let message = format!(
        "urdr needs the {category} for profile {profile}. urdr does not pass it to the model."
    );
    let params = form(message, category);
    let form_capable = context
        .client_capabilities()
        .and_then(|capabilities| capabilities.elicitation)
        .is_some_and(|elicitation| elicitation.form.is_some() || elicitation.url.is_none());
    if !form_capable {
        return Err(AppError::Call {
            reason: "this client cannot ask the user (no form elicitation); run urd timeline in a terminal",
        });
    }
    let stateless = context
        .protocol_version()
        .is_some_and(|version| !version.has_initialize());
    if stateless {
        let mut open = pending.lock().unwrap_or_else(|p| p.into_inner());
        return match (state, responses) {
            (Some(nonce), Some(responses)) => {
                open.take(&nonce, profile)?;
                let answer = responses
                    .get(ANSWER)
                    .and_then(|value| serde_json::from_value::<ElicitResult>(value.clone()).ok())
                    .ok_or(AppError::Call {
                        reason: "the client sent no answer to the key request; call timeline again",
                    })?;
                answered(answer).map(Asked::Value)
            }
            _ => {
                let nonce = open.issue(profile)?;
                let mut requests = InputRequests::new();
                requests.insert(
                    ANSWER.to_string(),
                    InputRequest::Elicitation(ElicitRequest::new(params)),
                );
                Ok(Asked::Input(InputRequiredResult::new(
                    Some(requests),
                    Some(nonce),
                )))
            }
        };
    }
    let answer = context
        .peer
        .create_elicitation(params)
        .await
        .map_err(|_| AppError::Call {
            reason: "the client did not answer the key request; run urd timeline in a terminal",
        })?;
    answered(answer).map(Asked::Value)
}

/// A form of one text field named after the category.
fn form(message: String, category: &str) -> ElicitRequestParams {
    let schema = json!({
        "type": "object",
        "properties": { ANSWER: { "type": "string", "title": category } },
        "required": [ANSWER],
    });
    ElicitRequestParams::FormElicitationParams {
        meta: None,
        message,
        requested_schema: serde_json::from_value(schema).expect("a fixed schema"),
    }
}

/// The value of an accepted answer; a declined or cancelled one says what
/// to do instead.
fn answered(answer: ElicitResult) -> Result<String, AppError> {
    match answer.action {
        ElicitationAction::Accept => answer
            .content
            .as_ref()
            .and_then(|content| content.get(ANSWER))
            .and_then(|value| value.as_str())
            .map(str::to_string)
            .ok_or(AppError::Call {
                reason: "the client accepted the key request without a key; call timeline again",
            }),
        ElicitationAction::Decline => Err(AppError::Call {
            reason: "the client declined the key request (some clients decline without asking); run urd timeline in a terminal",
        }),
        ElicitationAction::Cancel => Err(AppError::Call {
            reason: "the key request was cancelled; call timeline again or run urd timeline in a terminal",
        }),
        _ => Err(AppError::Call {
            reason: "the client answered the key request in a way urdr does not know; run urd timeline in a terminal",
        }),
    }
}
