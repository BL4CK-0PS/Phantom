//! `/api/v1/ws`: live notifications. Messages are pointers; clients fetch records
//! through REST. Pass `after_seq` to replay what was missed while disconnected.

use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use phantom_api_contracts::{error_code, Notification, Role};
use phantom_storage::{notify, PgPool};
use serde::Deserialize;
use tokio::sync::broadcast;
use tracing::warn;

use crate::auth::{require, AuthSession};
use crate::error::ApiError;
use crate::extract::ApiQuery;
use crate::security::origin_allowed;
use crate::AppState;

/// Replay sent on connect before switching to live messages.
const MAX_REPLAY: usize = 1000;
/// Close code 1013: try again later (the client fell behind).
const TRY_AGAIN_LATER: u16 = 1013;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WsQuery {
    after_seq: Option<i64>,
}

pub async fn handler(
    State(st): State<AppState>,
    auth: AuthSession,
    headers: HeaderMap,
    ApiQuery(q): ApiQuery<WsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if let Err(e) = require(&auth, Role::Analyst).await {
        return e.into_response();
    }
    if !origin_allowed(&headers, st.allowed_origin.as_deref()) {
        return ApiError::new(StatusCode::FORBIDDEN, error_code::FORBIDDEN, "origin not allowed").into_response();
    }
    // Subscribe before reading the backlog so nothing falls between the two.
    let rx = st.notifications.subscribe();
    ws.on_upgrade(move |socket| stream(socket, st.pool, rx, q.after_seq))
}

async fn stream(mut socket: WebSocket, pool: PgPool, mut rx: broadcast::Receiver<Notification>, after_seq: Option<i64>) {
    let mut last = 0;
    if let Some(after) = after_seq {
        last = after.max(0);
        let mut sent = 0;
        while sent < MAX_REPLAY {
            let page = match notify::after(&pool, last, 200).await {
                Ok(p) => p,
                Err(e) => {
                    warn!(error = %e, "notification replay failed");
                    return;
                }
            };
            for n in &page.items {
                if send(&mut socket, n).await.is_err() {
                    return;
                }
                last = n.seq;
                sent += 1;
            }
            if page.next_cursor.is_none() {
                break;
            }
        }
    }
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Ok(n) if n.seq > last => {
                    if send(&mut socket, &n).await.is_err() {
                        return;
                    }
                    last = n.seq;
                }
                Ok(_) => {}
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let frame = CloseFrame { code: TRY_AGAIN_LATER, reason: "fell behind; reconnect with after_seq".into() };
                    let _ = socket.send(Message::Close(Some(frame))).await;
                    return;
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
            incoming = socket.recv() => match incoming {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {} // Clients do not send commands.
            },
        }
    }
}

async fn send(socket: &mut WebSocket, n: &Notification) -> Result<(), ()> {
    let text = serde_json::to_string(n).map_err(|_| ())?;
    socket.send(Message::Text(text.into())).await.map_err(|_| ())
}

/// Polls the notifications table and fans new rows out to WebSocket clients.
pub async fn pump(pool: PgPool, tx: broadcast::Sender<Notification>, interval: Duration) {
    let mut last = match notify::latest_seq(&pool).await {
        Ok(s) => s,
        Err(e) => {
            warn!(error = %e, "cannot read latest notification; starting from 0");
            0
        }
    };
    loop {
        tokio::time::sleep(interval).await;
        match notify::after(&pool, last, 200).await {
            Ok(page) => {
                for n in page.items {
                    last = n.seq;
                    // No receivers is fine: nobody is connected.
                    let _ = tx.send(n);
                }
            }
            Err(e) => warn!(error = %e, "notification poll failed"),
        }
    }
}
