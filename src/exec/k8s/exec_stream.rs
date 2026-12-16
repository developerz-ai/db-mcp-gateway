//! The read side of a pod exec: a WebSocket the API server multiplexes
//! stdout, stderr and the exit status on (`v5.channel.k8s.io`, or v4 from an
//! older server).
//!
//! Only what that needs of RFC 6455 is here: server frames are unmasked, the
//! gateway sends nothing but pongs, and stdin is never opened.

use base64::Engine;
use reqwest::header::{CONNECTION, HeaderMap, HeaderName, HeaderValue, UPGRADE};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::ClusterError;

const STDOUT: u8 = 1;
const STDERR: u8 = 2;
const STATUS: u8 = 3;

const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
const OP_PONG: u8 = 10;

/// Largest frame accepted; the API server writes far smaller ones.
const FRAME_MAX_BYTES: u64 = 1024 * 1024;

/// What the command wrote, up to the cap, and how it ended.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    /// `None` when the stream was cut at the cap, or the API gave no code.
    pub exit_code: Option<i64>,
    pub truncated: bool,
}

/// The handshake headers. The API server's `Sec-WebSocket-Accept` is not
/// compared: it guards against a non-WebSocket peer, and this one was
/// authenticated by TLS and answered 101.
pub fn handshake_headers() -> Result<HeaderMap, ClusterError> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| ClusterError::Config("random source"))?;
    let key = base64::engine::general_purpose::STANDARD.encode(nonce);
    let key = HeaderValue::from_str(&key).map_err(|_| ClusterError::Config("random source"))?;
    Ok(HeaderMap::from_iter([
        (CONNECTION, HeaderValue::from_static("Upgrade")),
        (UPGRADE, HeaderValue::from_static("websocket")),
        (
            HeaderName::from_static("sec-websocket-version"),
            HeaderValue::from_static("13"),
        ),
        (HeaderName::from_static("sec-websocket-key"), key),
        (
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("v5.channel.k8s.io, v4.channel.k8s.io"),
        ),
    ]))
}

/// Read until the command's status arrives, the stream closes, or `max` bytes
/// of output were kept.
pub async fn read_output<S>(mut stream: S, max: usize) -> Result<ExecOutput, ClusterError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let mut output = ExecOutput::default();
    // A message may span frames; the channel byte leads its first one.
    let mut channel = None;
    let mut status = Vec::new();
    while let Some(frame) = read_frame(&mut stream).await? {
        let mut payload = frame.payload.as_slice();
        match frame.opcode {
            OP_CLOSE => break,
            OP_PING => {
                send_pong(&mut stream, payload).await?;
                continue;
            }
            OP_PONG => continue,
            _ => {}
        }
        if channel.is_none()
            && let Some((first, rest)) = payload.split_first()
        {
            channel = Some(*first);
            payload = rest;
        }
        let kept = stdout.len() + stderr.len();
        match channel {
            Some(STATUS) => status.extend_from_slice(payload),
            Some(STDOUT | STDERR) if kept + payload.len() > max => {
                let target = if channel == Some(STDOUT) {
                    &mut stdout
                } else {
                    &mut stderr
                };
                target.extend_from_slice(&payload[..max - kept]);
                output.truncated = true;
                break;
            }
            Some(STDOUT) => stdout.extend_from_slice(payload),
            Some(STDERR) => stderr.extend_from_slice(payload),
            _ => {}
        }
        if frame.last {
            if channel == Some(STATUS) && !status.is_empty() {
                output.exit_code = exit_code(&status);
                break;
            }
            channel = None;
        }
    }
    output.stdout = String::from_utf8_lossy(&stdout).into_owned();
    output.stderr = String::from_utf8_lossy(&stderr).into_owned();
    Ok(output)
}

/// The exit code in the API's `Status` object: 0 on success, else the
/// `ExitCode` cause. A command that never started has neither.
fn exit_code(status: &[u8]) -> Option<i64> {
    let status: Value = serde_json::from_slice(status).ok()?;
    if status["status"] == "Success" {
        return Some(0);
    }
    status["details"]["causes"]
        .as_array()?
        .iter()
        .find(|cause| cause["reason"] == "ExitCode")?["message"]
        .as_str()?
        .parse()
        .ok()
}

struct Frame {
    opcode: u8,
    last: bool,
    payload: Vec<u8>,
}

/// `None` at a clean end of stream.
async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<Frame>, ClusterError> {
    let mut head = [0u8; 2];
    match stream.read_exact(&mut head).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err(ClusterError::Interrupted),
    }
    // A server must not mask what it sends.
    if head[1] & 0x80 != 0 {
        return Err(ClusterError::Malformed);
    }
    let length = match head[1] {
        126 => u64::from(stream.read_u16().await.map_err(lost)?),
        127 => stream.read_u64().await.map_err(lost)?,
        short => u64::from(short),
    };
    if length > FRAME_MAX_BYTES {
        return Err(ClusterError::TooLarge);
    }
    let length = usize::try_from(length).map_err(|_| ClusterError::TooLarge)?;
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).await.map_err(lost)?;
    Ok(Some(Frame {
        opcode: head[0] & 0x0f,
        last: head[0] & 0x80 != 0,
        payload,
    }))
}

fn lost(_: std::io::Error) -> ClusterError {
    ClusterError::Interrupted
}

/// Answer a keepalive. Client frames must be masked; an all-zero mask is a
/// valid one and leaves the payload as it is.
async fn send_pong<S: AsyncWrite + Unpin>(stream: &mut S, ping: &[u8]) -> Result<(), ClusterError> {
    // RFC 6455: a control frame carries at most 125 bytes.
    let Ok(length @ 0..=125) = u8::try_from(ping.len()) else {
        return Err(ClusterError::Malformed);
    };
    let mut frame = vec![0x80 | OP_PONG, 0x80 | length, 0, 0, 0, 0];
    frame.extend_from_slice(ping);
    stream.write_all(&frame).await.map_err(lost)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINARY: u8 = 2;

    fn frame(opcode: u8, last: bool, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![opcode | if last { 0x80 } else { 0 }];
        match payload.len() {
            n @ 0..=125 => out.push(n as u8),
            n => {
                out.push(126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
        }
        out.extend_from_slice(payload);
        out
    }

    fn on(channel: u8, text: &str) -> Vec<u8> {
        let mut payload = vec![channel];
        payload.extend_from_slice(text.as_bytes());
        frame(BINARY, true, &payload)
    }

    async fn read(frames: Vec<Vec<u8>>, max: usize) -> Result<ExecOutput, ClusterError> {
        let (ours, mut theirs) = tokio::io::duplex(64 * 1024);
        theirs.write_all(&frames.concat()).await.unwrap();
        theirs.shutdown().await.unwrap();
        read_output(ours, max).await
    }

    #[tokio::test]
    async fn output_and_exit_code_are_read_from_their_channels() {
        let failed =
            r#"{"status":"Failure","details":{"causes":[{"reason":"ExitCode","message":"3"}]}}"#;
        let out = read(
            vec![
                on(1, ""),
                on(1, "hello "),
                on(2, "oops"),
                on(1, &"x".repeat(200)),
                on(3, failed),
            ],
            1000,
        )
        .await
        .unwrap();
        assert_eq!(out.stdout, format!("hello {}", "x".repeat(200)));
        assert_eq!((out.stderr.as_str(), out.exit_code), ("oops", Some(3)));
        assert!(!out.truncated);

        let ok = read(vec![on(3, r#"{"status":"Success"}"#)], 10)
            .await
            .unwrap();
        assert_eq!(ok.exit_code, Some(0));
    }

    #[tokio::test]
    async fn output_stops_at_the_cap() {
        let out = read(vec![on(1, "12345"), on(2, "67890"), on(1, "never")], 7)
            .await
            .unwrap();
        assert_eq!((out.stdout.as_str(), out.stderr.as_str()), ("12345", "67"));
        assert!(out.truncated);
        assert_eq!(out.exit_code, None);
    }

    #[tokio::test]
    async fn a_ping_is_answered_and_a_split_message_joined() {
        let (ours, mut theirs) = tokio::io::duplex(1024);
        let frames = [
            frame(OP_PING, true, b"hi"),
            frame(BINARY, false, b"\x01ab"),
            frame(0, true, b"cd"),
            frame(OP_CLOSE, true, b""),
        ];
        theirs.write_all(&frames.concat()).await.unwrap();
        let out = read_output(ours, 100).await.unwrap();
        assert_eq!(out.stdout, "abcd");
        let mut pong = [0u8; 8];
        theirs.read_exact(&mut pong).await.unwrap();
        assert_eq!(pong, [0x8a, 0x82, 0, 0, 0, 0, b'h', b'i']);
    }

    #[tokio::test]
    async fn a_hostile_frame_is_refused_before_it_is_buffered() {
        let mut huge = vec![0x82, 127];
        huge.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(read(vec![huge], 10).await, Err(ClusterError::TooLarge));
        assert_eq!(
            read(vec![vec![0x82, 0x81, 0, 0, 0, 0, 1]], 10).await,
            Err(ClusterError::Malformed)
        );
        assert_eq!(
            read(vec![vec![0x82, 5, 1]], 10).await,
            Err(ClusterError::Interrupted)
        );
    }
}
