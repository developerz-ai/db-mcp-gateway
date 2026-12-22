//! Test support for the state-DB stall, failover and migration tests: a TCP
//! proxy that can stall or cut the state DB, and a throwaway database on its
//! server.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::common::env::state_db_url;
use crate::permissions_listener_liveness_real_db::eventually;
use crate::pg_unnamed_statements_real_db::{Frames, message};
use sqlx::{Connection, Executor, PgConnection, PgPool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

/// Forwards to the state DB. A stalled connection stays open and carries
/// nothing either way; what the client sends meanwhile is kept, and delivered
/// if the stall ends.
pub struct StallProxy {
    port: u16,
    stalled: Arc<AtomicBool>,
    refusing: Arc<AtomicBool>,
    conns: Arc<Mutex<Vec<Arc<Conn>>>>,
    armed: Arc<Mutex<Option<(&'static str, Fault)>>>,
}

/// What becomes of the connection that sends a chosen text.
#[derive(Clone, Copy)]
pub enum Fault {
    /// It carries nothing from then on, that text included, and stays open.
    GoSilent,
    /// The server gets the text and acts on it; the client is cut off before
    /// the answer.
    LoseAnswer,
    /// A pooler answers in the server's place, which never sees the text: an
    /// error of this severity and SQLSTATE without a source location.
    PoolerError(&'static str, &'static str),
}

impl Fault {
    /// What the client hears instead of the server's answer: the error, and
    /// that the connection is ready for the next statement.
    fn answer(self) -> Option<Vec<u8>> {
        let Self::PoolerError(severity, sqlstate) = self else {
            return None;
        };
        let fields = format!("S{severity}\0V{severity}\0C{sqlstate}\0Mnot from the server\0\0");
        let length = u32::try_from(fields.len() + 4).unwrap().to_be_bytes();
        Some([b"E", &length[..], fields.as_bytes(), b"Z\0\0\0\x05I"].concat())
    }
}

/// One client connection as the proxy saw it.
pub struct Conn {
    flowing: watch::Sender<bool>,
    cut: watch::Sender<bool>,
    armed: Arc<Mutex<Option<(&'static str, Fault)>>>,
    losing: AtomicBool,
    sent: Mutex<Vec<u8>>,
    heard: Mutex<Vec<u8>>,
    /// Times the client sent something after hearing from the server.
    round_trips: AtomicUsize,
    answered: AtomicBool,
    closed: AtomicBool,
}

impl Conn {
    pub fn has_sent(&self, needle: &str) -> bool {
        contains(&self.sent.lock().unwrap(), needle)
    }

    /// The server's answers contained `needle`.
    pub fn has_heard(&self, needle: &str) -> bool {
        contains(&self.heard.lock().unwrap(), needle)
    }

    /// It carries nothing, though neither side has closed it.
    pub fn is_silent(&self) -> bool {
        !*self.flowing.borrow()
    }

    /// The client closed its side.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// The answer the client gets in the server's place, if any.
    fn meet_fault(&self, sent: &[u8]) -> Option<Vec<u8>> {
        let mut armed = self.armed.lock().unwrap();
        let (_, fault) = armed.take_if(|(needle, _)| contains(sent, needle))?;
        match fault {
            Fault::GoSilent => {
                self.flowing.send_replace(false);
            }
            Fault::LoseAnswer => self.losing.store(true, Ordering::SeqCst),
            Fault::PoolerError(..) => {}
        }
        fault.answer()
    }
}

fn contains(bytes: &[u8], needle: &str) -> bool {
    String::from_utf8_lossy(bytes).contains(needle)
}

impl StallProxy {
    pub async fn start() -> Self {
        let upstream = url::Url::parse(&state_db_url()).expect("state DB URL");
        let upstream = (
            upstream.host_str().expect("host").to_owned(),
            upstream.port().unwrap_or(5432),
        );
        let socket = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let proxy = Self {
            port: socket.local_addr().expect("addr").port(),
            stalled: Arc::default(),
            refusing: Arc::default(),
            conns: Arc::default(),
            armed: Arc::default(),
        };
        let (stalled, conns) = (proxy.stalled.clone(), proxy.conns.clone());
        let (armed, refusing) = (proxy.armed.clone(), proxy.refusing.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = socket.accept().await {
                if refusing.load(Ordering::SeqCst) {
                    continue;
                }
                let conn = Arc::new(Conn {
                    flowing: watch::Sender::new(!stalled.load(Ordering::SeqCst)),
                    cut: watch::Sender::new(false),
                    armed: armed.clone(),
                    losing: AtomicBool::new(false),
                    sent: Mutex::default(),
                    heard: Mutex::default(),
                    round_trips: AtomicUsize::new(0),
                    answered: AtomicBool::new(true),
                    closed: AtomicBool::new(false),
                });
                conns.lock().unwrap().push(conn.clone());
                tokio::spawn(forward(client, upstream.clone(), conn));
            }
        });
        proxy
    }

    /// `url` through the proxy, in plaintext so that it can read along.
    pub fn url(&self, url: &str) -> String {
        through(self.port, url)
    }

    /// The server stops answering: every connection, new ones included.
    pub fn stall(&self) {
        self.stalled.store(true, Ordering::SeqCst);
        self.drop_silently();
    }

    /// Everything held back is delivered.
    pub fn resume(&self) {
        self.stalled.store(false, Ordering::SeqCst);
        for conn in self.conns() {
            conn.flowing.send_replace(true);
        }
    }

    /// Every open connection goes dead without a word, the way a firewall
    /// drops one; new connections work.
    pub fn drop_silently(&self) {
        for conn in self.conns() {
            conn.flowing.send_replace(false);
        }
    }

    /// While the others are held back, deliver what the connection has that
    /// sent `needle`; or, if `cut`, break it.
    pub fn single_out(&self, needle: &str, cut: bool) {
        for conn in self.conns().iter().filter(|conn| conn.has_sent(needle)) {
            let of = if cut { &conn.cut } else { &conn.flowing };
            of.send_replace(true);
        }
    }

    /// Every open connection breaks, as in a restart of the server; new
    /// connections work.
    pub fn cut(&self) {
        for conn in self.conns() {
            conn.cut.send_replace(true);
        }
    }

    /// Close every connection, the open ones and new ones, as a proxy with no
    /// server behind it does. Until told otherwise.
    pub fn refuse(&self, refusing: bool) {
        self.refusing.store(refusing, Ordering::SeqCst);
        if refusing {
            self.cut();
        }
    }

    /// `fault` befalls the next connection that sends `needle`, once.
    pub fn when_sent(&self, needle: &'static str, fault: Fault) {
        *self.armed.lock().unwrap() = Some((needle, fault));
    }

    /// The fault [`Self::when_sent`] ordered has befallen a connection.
    pub fn fault_met(&self) -> bool {
        self.armed.lock().unwrap().is_none()
    }

    pub fn conns(&self) -> Vec<Arc<Conn>> {
        self.conns.lock().unwrap().clone()
    }

    /// Wait until a fenced call has asked for its turn and rolled back, since
    /// another one holds the key.
    pub async fn until_a_fenced_call_is_turned_away(&self) {
        eventually("the call asks for its turn in vain", || async {
            let conns = self.conns();
            let mut asked = conns
                .iter()
                .filter(|conn| conn.has_sent("WITH free AS MATERIALIZED"));
            asked.any(|conn| conn.has_sent("ROLLBACK"))
        })
        .await;
    }

    pub fn round_trips(&self) -> usize {
        let per_conn = |conn: &Arc<Conn>| conn.round_trips.load(Ordering::SeqCst);
        self.conns().iter().map(per_conn).sum()
    }
}

async fn forward(client: TcpStream, upstream: (String, u16), conn: Arc<Conn>) {
    let Ok(server) = TcpStream::connect(upstream).await else {
        return;
    };
    let (from_client, to_client) = client.into_split();
    let (from_server, to_server) = server.into_split();
    let (held, deliver) = mpsc::unbounded_channel();
    let (answer, answers) = mpsc::unbounded_channel();
    let mut cut = conn.cut.subscribe();
    let carry = async {
        tokio::join!(
            listen_to_client(from_client, held, answer, conn.clone()),
            deliver_to_server(deliver, to_server, conn.clone()),
            deliver_to_client(from_server, answers, to_client, conn.clone()),
        )
    };
    tokio::select! {
        _ = carry => {}
        _ = cut.wait_for(|cut| *cut) => {}
    }
}

async fn listen_to_client(
    mut client: OwnedReadHalf,
    held: mpsc::UnboundedSender<Vec<u8>>,
    answer: mpsc::UnboundedSender<Vec<u8>>,
    conn: Arc<Conn>,
) {
    let mut buf = [0u8; 8192];
    while let Ok(n @ 1..) = client.read(&mut buf).await {
        conn.sent.lock().unwrap().extend_from_slice(&buf[..n]);
        let answered = conn.meet_fault(&buf[..n]);
        if conn.answered.swap(false, Ordering::SeqCst) {
            conn.round_trips.fetch_add(1, Ordering::SeqCst);
        }
        let _ = match answered {
            Some(bytes) => answer.send(bytes),
            None => held.send(buf[..n].to_vec()),
        };
    }
    conn.closed.store(true, Ordering::SeqCst);
}

async fn deliver_to_server(
    mut held: mpsc::UnboundedReceiver<Vec<u8>>,
    mut server: OwnedWriteHalf,
    conn: Arc<Conn>,
) {
    let mut flowing = conn.flowing.subscribe();
    while let Some(bytes) = held.recv().await {
        if flowing.wait_for(|flowing| *flowing).await.is_err()
            || server.write_all(&bytes).await.is_err()
        {
            return;
        }
    }
}

async fn deliver_to_client(
    mut server: OwnedReadHalf,
    mut answers: mpsc::UnboundedReceiver<Vec<u8>>,
    mut client: OwnedWriteHalf,
    conn: Arc<Conn>,
) {
    let mut flowing = conn.flowing.subscribe();
    let mut buf = [0u8; 8192];
    loop {
        let n = tokio::select! {
            read = server.read(&mut buf) => match read {
                Ok(n @ 1..) => n,
                _ => return,
            },
            Some(answer) = answers.recv() => {
                buf[..answer.len()].copy_from_slice(&answer);
                answer.len()
            }
        };
        if flowing.wait_for(|flowing| *flowing).await.is_err() {
            return;
        }
        if conn.losing.load(Ordering::SeqCst) {
            conn.cut.send_replace(true);
            return;
        }
        conn.heard.lock().unwrap().extend_from_slice(&buf[..n]);
        conn.answered.store(true, Ordering::SeqCst);
        if client.write_all(&buf[..n]).await.is_err() {
            return;
        }
    }
}

/// A pooler in session mode that treats a server connection the way pgcat
/// does when its client goes, politely or not: an open transaction is rolled
/// back, settings and prepared statements are reset, and the next client gets
/// the connection. A session's advisory locks stay on it.
pub struct SessionPooler {
    port: u16,
}

/// Server connections whose client has gone; the last one in is the first out.
type Kept = Arc<Mutex<Vec<TcpStream>>>;

const CHECK_IN: &[u8] = b"ROLLBACK; RESET ALL; DEALLOCATE ALL; SELECT 'checked in'\0";

impl SessionPooler {
    /// In front of the server `url` names, for that one database and role.
    pub async fn start(url: &str) -> Self {
        let url = url::Url::parse(url).expect("state DB URL");
        let upstream = (
            url.host_str().expect("host").to_owned(),
            url.port().unwrap_or(5432),
        );
        let socket = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = socket.local_addr().expect("addr").port();
        let kept = Kept::default();
        tokio::spawn(async move {
            while let Ok((client, _)) = socket.accept().await {
                tokio::spawn(Self::serve(client, upstream.clone(), kept.clone()));
            }
        });
        Self { port }
    }

    /// `url` through the pooler.
    pub fn url(&self, url: &str) -> String {
        through(self.port, url)
    }

    async fn serve(mut client: TcpStream, upstream: (String, u16), kept: Kept) {
        let reused = kept.lock().unwrap().pop();
        // A server that knows its client by now is not greeted again: the
        // pooler answers the login itself.
        let mut greet = reused.is_some();
        let mut server = match reused {
            Some(server) => server,
            None => TcpStream::connect(upstream).await.expect("state DB up"),
        };
        let mut frames = Frames::from_client();
        let (mut asked, mut answered) = (vec![0u8; 65536], vec![0u8; 65536]);
        'client: loop {
            tokio::select! {
                read = client.read(&mut asked) => {
                    let Ok(n @ 1..) = read else { break };
                    for frame in frames.feed(&asked[..n]) {
                        if std::mem::take(&mut greet) {
                            let welcome = [message(b'R', &[0; 4]), message(b'Z', b"I")].concat();
                            let _ = client.write_all(&welcome).await;
                        } else if frame.kind == Some(b'X') {
                            break 'client;
                        } else {
                            server.write_all(&frame.raw).await.expect("server listens");
                        }
                    }
                }
                read = server.read(&mut answered) => {
                    let Ok(n @ 1..) = read else { return };
                    let _ = client.write_all(&answered[..n]).await;
                }
            }
        }
        drop(client);
        // What the client left running answers first.
        let mut heard = Vec::new();
        let sent = server.write_all(&message(b'Q', CHECK_IN)).await;
        while sent.is_ok() && !(contains(&heard, "checked in") && heard.ends_with(b"\x05I")) {
            match server.read(&mut answered).await {
                Ok(n @ 1..) => heard.extend_from_slice(&answered[..n]),
                _ => return,
            }
        }
        kept.lock().unwrap().push(server);
    }
}

/// `url` with a local port in place of its server's, in plaintext.
fn through(port: u16, url: &str) -> String {
    let mut url = url::Url::parse(url).expect("state DB URL");
    url.set_host(Some("127.0.0.1")).expect("host");
    url.set_port(Some(port)).expect("port");
    url.set_query(Some("sslmode=disable"));
    url.into()
}

/// Close every connection of `pool`, as the failover of its server does.
pub async fn close_all(pool: &PgPool) {
    eventually("no connection is left", || async {
        while let Some(idle) = pool.try_acquire() {
            idle.close().await.expect("close");
        }
        pool.size() == 0
    })
    .await;
}

/// An empty database on the state server, for a test that sweeps a whole
/// table or migrates. [`Self::drop_database`] is the test's last step.
pub struct ScratchDatabase {
    admin: PgConnection,
    name: String,
    pub url: String,
}

impl ScratchDatabase {
    pub async fn create() -> Self {
        // A plain connection: a gateway pool's statement timeout is not for
        // CREATE and DROP DATABASE on a loaded server.
        let mut admin = PgConnection::connect(&state_db_url())
            .await
            .expect("state DB up (run `bin/dev up`)");
        let name = format!("audit_scratch_{}", Uuid::new_v4().simple());
        admin
            .execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE \"{name}\"")))
            .await
            .expect("create the scratch database");
        let mut url = url::Url::parse(&state_db_url()).expect("state DB URL");
        url.set_path(&name);
        Self {
            admin,
            name,
            url: url.into(),
        }
    }

    /// Whether sessions opened from now on may write, as when the name leads
    /// to a standby. Sessions already open keep what they have.
    pub async fn set_read_only(&mut self, read_only: bool) {
        self.alter(if read_only {
            "SET default_transaction_read_only = on"
        } else {
            "RESET default_transaction_read_only"
        })
        .await;
    }

    /// `change` a setting for sessions opened from now on.
    pub async fn alter(&mut self, change: &str) {
        let alter = format!("ALTER DATABASE \"{}\" {change}", self.name);
        self.admin
            .execute(sqlx::AssertSqlSafe(alter))
            .await
            .expect("alter the scratch database");
    }

    pub async fn drop_database(mut self) {
        let drop = format!("DROP DATABASE \"{}\" WITH (FORCE)", self.name);
        self.admin
            .execute(sqlx::AssertSqlSafe(drop))
            .await
            .expect("drop the scratch database");
    }
}
