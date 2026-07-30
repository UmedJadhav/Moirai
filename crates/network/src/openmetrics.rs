//! Mutually authenticated, bounded HTTP exposure for `OpenMetrics` snapshots.

use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use moirai_observability::OpenMetricsSink;

use super::{
    AuditAction, AuditOutcome, DeadlineIo, LISTENER_FAILED, LISTENER_RUNNING, LISTENER_STOPPED,
    ListenerStatus, NetworkError, ReloadableServerTlsConfig, SecureRequestControls,
    ServiceLifecycle, ServiceState, opaque_audit_correlation, record_audit_with_correlation,
    record_terminal_audit_with_id,
};

const METRICS_PATH: &str = "/metrics";
const MAX_HEADER_COUNT: usize = 32;
const MAX_ACCEPT_BYTES: usize = 1_024;
const MAX_ACCEPT_ENCODING_BYTES: usize = 128;
const MAX_SCRAPE_TIMEOUT_BYTES: usize = 32;
const MAX_HTTP_RESPONSE_OVERHEAD: usize = 512;
const MIN_REQUEST_BYTES: usize = 2 * 1_024;
const MIN_RESPONSE_BYTES: usize = 2_048;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 64;
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Validated resource and deadline bounds for the metrics listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenMetricsServerConfig {
    /// Largest complete HTTP request header block.
    pub max_request_bytes: usize,
    /// Largest complete HTTP response, including headers.
    pub max_response_bytes: usize,
    /// Maximum accepted connections with live handlers.
    pub max_connections: usize,
    /// TLS handshake and HTTP request read deadline.
    pub read_timeout: Duration,
    /// Complete response write deadline.
    pub write_timeout: Duration,
}

impl OpenMetricsServerConfig {
    /// Maximum body size that can fit inside the response bound.
    #[must_use]
    pub fn max_snapshot_bytes(self) -> Option<usize> {
        self.max_response_bytes
            .checked_sub(MAX_HTTP_RESPONSE_OVERHEAD)
    }
}

/// Evidence returned after the metrics listener and all handlers stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenMetricsShutdownReport {
    /// Handlers still live after all joins completed; always zero on success.
    pub active_connections: usize,
}

/// Control handle for a running authenticated metrics listener.
#[derive(Debug)]
pub struct OpenMetricsServerHandle {
    address: SocketAddr,
    stopping: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    connections: Arc<AtomicUsize>,
    listener_status: Arc<AtomicU8>,
}

impl OpenMetricsServerHandle {
    /// Returns the bound address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Returns the current accept-loop status.
    #[must_use]
    pub fn listener_status(&self) -> ListenerStatus {
        ListenerStatus::from_raw(self.listener_status.load(Ordering::Acquire))
    }

    /// Returns the number of live handlers.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.connections.load(Ordering::Acquire)
    }

    /// Stops accepting connections and waits for all handlers until `deadline`.
    ///
    /// # Errors
    ///
    /// Returns a typed deadline, synchronization, I/O, or worker failure.
    pub fn shutdown_until(
        &mut self,
        deadline: Instant,
    ) -> Result<OpenMetricsShutdownReport, NetworkError> {
        self.stopping.store(true, Ordering::Release);
        let wake_timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(5));
        if !wake_timeout.is_zero() {
            let _ = TcpStream::connect_timeout(&self.address, wake_timeout);
        }
        loop {
            reap_finished(&self.workers)?;
            if self.join.as_ref().is_some_and(JoinHandle::is_finished) {
                if let Some(join) = self.join.take() {
                    join.join()
                        .map_err(|_| NetworkError::ServerThreadPanicked)?;
                }
            }
            let workers_empty = self
                .workers
                .lock()
                .map_err(|_| NetworkError::LockPoisoned)?
                .is_empty();
            if self.join.is_none() && workers_empty {
                return Ok(OpenMetricsShutdownReport {
                    active_connections: self.active_connections(),
                });
            }
            if Instant::now() >= deadline {
                return Err(NetworkError::ShutdownDeadlineExceeded {
                    active_connections: self.active_connections(),
                    active_requests: 0,
                });
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for OpenMetricsServerHandle {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.address, Duration::from_millis(1));
        if self.join.as_ref().is_some_and(JoinHandle::is_finished) {
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        } else {
            let _ = self.join.take();
        }
    }
}

/// Starts a mutually authenticated HTTP/1.1 endpoint serving `GET /metrics`.
///
/// The listener shares the service's reloadable TLS identity, certificate
/// principal authorization, audit sink, and lifecycle state. Only a complete
/// bounded snapshot is sent. Every connection handles exactly one request.
///
/// # Errors
///
/// Returns an error for invalid bounds, address resolution, listener setup, or
/// worker construction.
pub fn start_openmetrics_server(
    address: impl ToSocketAddrs,
    config: OpenMetricsServerConfig,
    state: ServiceState,
    tls: ReloadableServerTlsConfig,
    controls: SecureRequestControls,
    sink: Arc<OpenMetricsSink>,
) -> Result<OpenMetricsServerHandle, NetworkError> {
    validate_config(config)?;
    let listener = TcpListener::bind(address)?;
    let address = listener.local_addr()?;
    listener.set_nonblocking(true)?;
    let stopping = Arc::new(AtomicBool::new(false));
    let workers = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let listener_status = Arc::new(AtomicU8::new(LISTENER_RUNNING));

    let thread_stopping = Arc::clone(&stopping);
    let thread_workers = Arc::clone(&workers);
    let thread_connections = Arc::clone(&connections);
    let thread_status = Arc::clone(&listener_status);
    let thread_state = state.clone();
    let join = thread::Builder::new()
        .name("moirai-openmetrics-listener".to_owned())
        .spawn(move || {
            loop {
                if thread_stopping.load(Ordering::Acquire) {
                    thread_status.store(LISTENER_STOPPED, Ordering::Release);
                    break;
                }
                if reap_or_fail(&thread_workers, &thread_state, &thread_status) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let previous = thread_connections.fetch_add(1, Ordering::AcqRel);
                        if previous >= config.max_connections {
                            thread_connections.fetch_sub(1, Ordering::AcqRel);
                            drop(stream);
                            continue;
                        }
                        let worker_state = state.clone();
                        let worker_tls = tls.clone();
                        let worker_controls = controls.clone();
                        let worker_sink = Arc::clone(&sink);
                        let worker_connections = Arc::clone(&thread_connections);
                        match thread::Builder::new()
                            .name("moirai-openmetrics-connection".to_owned())
                            .spawn(move || {
                                let _guard = ConnectionGuard(worker_connections);
                                let _ = handle_connection(
                                    stream,
                                    config,
                                    &worker_state,
                                    &worker_tls,
                                    &worker_controls,
                                    &worker_sink,
                                );
                            }) {
                            Ok(worker) => {
                                if let Ok(mut handles) = thread_workers.lock() {
                                    handles.push(worker);
                                }
                            }
                            Err(_) => {
                                thread_connections.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => {
                        let _ = thread_state.mark_poisoned();
                        thread_status.store(LISTENER_FAILED, Ordering::Release);
                        break;
                    }
                }
            }
            if reap_finished(&thread_workers).is_err() && !thread_stopping.load(Ordering::Acquire) {
                let _ = thread_state.mark_poisoned();
                thread_status.store(LISTENER_FAILED, Ordering::Release);
            }
        })?;

    Ok(OpenMetricsServerHandle {
        address,
        stopping,
        join: Some(join),
        workers,
        connections,
        listener_status,
    })
}

struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn validate_config(config: OpenMetricsServerConfig) -> Result<(), NetworkError> {
    if !(MIN_REQUEST_BYTES..=MAX_REQUEST_BYTES).contains(&config.max_request_bytes)
        || !(MIN_RESPONSE_BYTES..=MAX_RESPONSE_BYTES).contains(&config.max_response_bytes)
        || config.max_snapshot_bytes().is_none_or(|value| value == 0)
        || !(1..=MAX_CONNECTIONS).contains(&config.max_connections)
        || config.read_timeout.is_zero()
        || config.read_timeout > MAX_TIMEOUT
        || config.write_timeout.is_zero()
        || config.write_timeout > MAX_TIMEOUT
    {
        return Err(NetworkError::InvalidConfiguration);
    }
    Ok(())
}

fn reap_finished(workers: &Mutex<Vec<JoinHandle<()>>>) -> Result<(), NetworkError> {
    let mut workers = workers.lock().map_err(|_| NetworkError::LockPoisoned)?;
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            workers
                .swap_remove(index)
                .join()
                .map_err(|_| NetworkError::ServerThreadPanicked)?;
        } else {
            index += 1;
        }
    }
    Ok(())
}

fn reap_or_fail(
    workers: &Mutex<Vec<JoinHandle<()>>>,
    state: &ServiceState,
    listener_status: &AtomicU8,
) -> bool {
    if reap_finished(workers).is_ok() {
        return false;
    }
    let _ = state.mark_poisoned();
    listener_status.store(LISTENER_FAILED, Ordering::Release);
    true
}

fn handle_connection(
    mut stream: TcpStream,
    config: OpenMetricsServerConfig,
    state: &ServiceState,
    reloadable: &ReloadableServerTlsConfig,
    controls: &SecureRequestControls,
    sink: &OpenMetricsSink,
) -> Result<(), NetworkError> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(config.read_timeout))?;
    stream.set_write_timeout(Some(config.write_timeout))?;
    let tls = reloadable.snapshot()?;
    let mut connection = rustls::ServerConnection::new(tls.config)
        .map_err(|_| NetworkError::InvalidTlsConfiguration)?;
    let deadline = Instant::now()
        .checked_add(config.read_timeout)
        .ok_or(NetworkError::InvalidConfiguration)?;
    {
        let mut handshake_io = DeadlineIo {
            stream: &mut stream,
            deadline,
        };
        while connection.is_handshaking() {
            connection
                .complete_io(&mut handshake_io)
                .map_err(|_| NetworkError::TlsHandshakeFailed)?;
        }
    }
    stream.set_read_timeout(Some(config.read_timeout))?;
    stream.set_write_timeout(Some(config.write_timeout))?;
    let leaf = connection
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .ok_or(NetworkError::PeerAuthenticationFailed)?;
    let principal = tls.authenticator.authenticate(leaf.as_ref())?;
    let audit_correlation = opaque_audit_correlation()?;
    let mut secured = rustls::StreamOwned::new(connection, stream);
    let request_deadline = Instant::now()
        .checked_add(config.read_timeout)
        .ok_or(NetworkError::InvalidConfiguration)?;
    let mut successful_scrape = false;
    let mut discard_inbound = false;
    let response = serve_request(
        &mut secured,
        request_deadline,
        config,
        state,
        controls,
        &principal,
        audit_correlation,
        sink,
        &mut successful_scrape,
        &mut discard_inbound,
    )?;
    if discard_inbound {
        secured.sock.shutdown(Shutdown::Read)?;
    }
    let response_deadline = Instant::now()
        .checked_add(config.write_timeout)
        .ok_or(NetworkError::InvalidConfiguration)?;
    if let Err(error) = write_response_until(&mut secured, &response, response_deadline) {
        if successful_scrape {
            record_terminal_audit_with_id(
                controls,
                &principal,
                AuditAction::Monitor,
                AuditOutcome::Failed,
                audit_correlation,
                None,
                None,
            )?;
        }
        return Err(error);
    }
    if successful_scrape {
        record_terminal_audit_with_id(
            controls,
            &principal,
            AuditAction::Monitor,
            AuditOutcome::Succeeded,
            audit_correlation,
            None,
            None,
        )?;
    }
    secured.conn.send_close_notify();
    while secured.conn.wants_write() {
        let remaining = response_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        secured.sock.set_write_timeout(Some(remaining))?;
        match secured.conn.write_tls(&mut secured.sock) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    Ok(())
}

fn write_response_until(
    stream: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    mut response: &[u8],
    deadline: Instant,
) -> Result<(), NetworkError> {
    while !response.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NetworkError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "metrics response deadline exceeded",
            )));
        }
        stream.sock.set_write_timeout(Some(remaining))?;
        match stream.write(response) {
            Ok(0) => {
                return Err(NetworkError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "metrics response made no progress",
                )));
            }
            Ok(written) => response = &response[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(NetworkError::Io(error)),
        }
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(NetworkError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "metrics response deadline exceeded",
        )));
    }
    stream.sock.set_write_timeout(Some(remaining))?;
    stream.flush().map_err(NetworkError::Io)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn serve_request(
    stream: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    request_deadline: Instant,
    config: OpenMetricsServerConfig,
    state: &ServiceState,
    controls: &SecureRequestControls,
    principal: &super::CertificatePrincipal,
    audit_correlation: super::AuditRequestId,
    sink: &OpenMetricsSink,
    successful_scrape: &mut bool,
    discard_inbound: &mut bool,
) -> Result<Vec<u8>, NetworkError> {
    let permit = match controls
        .authorization
        .admit(principal, super::security::Operation::Monitor)
    {
        Ok(permit) => permit,
        Err(error) => {
            *discard_inbound = true;
            record_audit_with_correlation(
                controls,
                principal,
                AuditAction::Monitor,
                AuditOutcome::Denied,
                Some(audit_correlation),
            )?;
            return if matches!(
                error,
                super::security::AuthorizationError::SynchronizationUnavailable
                    | super::security::AuthorizationError::PolicyPersistenceUnavailable
            ) {
                bounded_response(config.max_response_bytes, 503, "Service Unavailable", "")
            } else {
                bounded_response(config.max_response_bytes, 403, "Forbidden", "")
            };
        }
    };
    record_audit_with_correlation(
        controls,
        principal,
        AuditAction::Monitor,
        AuditOutcome::Allowed,
        Some(audit_correlation),
    )?;
    let request = match read_request(stream, config.max_request_bytes, request_deadline) {
        Ok(request) => request,
        Err(RequestError::TooLarge) => {
            record_audit_with_correlation(
                controls,
                principal,
                AuditAction::ProtocolValidation,
                AuditOutcome::Denied,
                None,
            )?;
            return bounded_response(config.max_response_bytes, 413, "Payload Too Large", "");
        }
        Err(RequestError::Malformed) => {
            record_audit_with_correlation(
                controls,
                principal,
                AuditAction::ProtocolValidation,
                AuditOutcome::Denied,
                None,
            )?;
            return bounded_response(config.max_response_bytes, 400, "Bad Request", "");
        }
        Err(RequestError::Timeout) => {
            record_audit_with_correlation(
                controls,
                principal,
                AuditAction::ProtocolValidation,
                AuditOutcome::Denied,
                None,
            )?;
            return bounded_response(config.max_response_bytes, 408, "Request Timeout", "");
        }
    };
    if request.method != "GET" {
        record_endpoint_rejection(controls, principal)?;
        return bounded_response(config.max_response_bytes, 405, "Method Not Allowed", "");
    }
    if request.path != METRICS_PATH {
        record_endpoint_rejection(controls, principal)?;
        return bounded_response(config.max_response_bytes, 404, "Not Found", "");
    }
    if !request.accepts_openmetrics {
        record_endpoint_rejection(controls, principal)?;
        return bounded_response(config.max_response_bytes, 406, "Not Acceptable", "");
    }
    if state.lifecycle()? != ServiceLifecycle::Ready {
        record_audit_with_correlation(
            controls,
            principal,
            AuditAction::Monitor,
            AuditOutcome::Failed,
            Some(audit_correlation),
        )?;
        return bounded_response(config.max_response_bytes, 503, "Service Unavailable", "");
    }
    let Ok(snapshot) = sink.snapshot() else {
        record_audit_with_correlation(
            controls,
            principal,
            AuditAction::Monitor,
            AuditOutcome::Failed,
            Some(audit_correlation),
        )?;
        return bounded_response(config.max_response_bytes, 503, "Service Unavailable", "");
    };
    let response = match openmetrics_response(config.max_response_bytes, snapshot.as_str()) {
        Ok(response) => response,
        Err(ResponseBuildError::TooLarge) => {
            record_audit_with_correlation(
                controls,
                principal,
                AuditAction::Monitor,
                AuditOutcome::Failed,
                Some(audit_correlation),
            )?;
            return bounded_response(config.max_response_bytes, 503, "Service Unavailable", "");
        }
    };
    *successful_scrape = true;
    drop(permit);
    Ok(response)
}

fn record_endpoint_rejection(
    controls: &SecureRequestControls,
    principal: &super::CertificatePrincipal,
) -> Result<(), NetworkError> {
    record_audit_with_correlation(
        controls,
        principal,
        AuditAction::ProtocolValidation,
        AuditOutcome::Denied,
        None,
    )
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRequest {
    method: String,
    path: String,
    accepts_openmetrics: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestError {
    TooLarge,
    Malformed,
    Timeout,
}

fn read_request(
    stream: &mut rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
    maximum: usize,
    deadline: Instant,
) -> Result<ParsedRequest, RequestError> {
    let mut bytes = Vec::with_capacity(maximum.min(4_096));
    let mut byte = [0_u8; 1];
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() == maximum {
            return Err(RequestError::TooLarge);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(RequestError::Timeout);
        }
        stream
            .sock
            .set_read_timeout(Some(remaining))
            .map_err(|_| RequestError::Malformed)?;
        match stream.read(&mut byte) {
            Ok(0) => return Err(RequestError::Malformed),
            Ok(1) => bytes.push(byte[0]),
            Ok(_) => unreachable!("one-byte reads cannot return more than one byte"),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(RequestError::Timeout);
            }
            Err(_) => return Err(RequestError::Malformed),
        }
    }
    parse_request(&bytes)
}

fn parse_request(bytes: &[u8]) -> Result<ParsedRequest, RequestError> {
    if !bytes.is_ascii() || !bytes.ends_with(b"\r\n\r\n") {
        return Err(RequestError::Malformed);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| RequestError::Malformed)?;
    let mut lines = text[..text.len().saturating_sub(4)].split("\r\n");
    let request_line = lines.next().ok_or(RequestError::Malformed)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(RequestError::Malformed)?;
    let path = parts.next().ok_or(RequestError::Malformed)?;
    let version = parts.next().ok_or(RequestError::Malformed)?;
    if parts.next().is_some()
        || method.is_empty()
        || path.is_empty()
        || version != "HTTP/1.1"
        || !method.bytes().all(|byte| byte.is_ascii_uppercase())
        || path
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(RequestError::Malformed);
    }
    let mut names = BTreeSet::new();
    let mut host = false;
    let mut accepts_openmetrics = true;
    for (count, line) in lines.enumerate() {
        if count >= MAX_HEADER_COUNT || line.is_empty() {
            return Err(RequestError::Malformed);
        }
        let (name, value) = line.split_once(':').ok_or(RequestError::Malformed)?;
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        if value.is_empty()
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
            || !names.insert(name.clone())
        {
            return Err(RequestError::Malformed);
        }
        match name.as_str() {
            "host" => host = true,
            "accept" => {
                accepts_openmetrics = parse_accept(value)?;
            }
            "accept-encoding" if valid_accept_encoding(value) => {}
            "x-prometheus-scrape-timeout-seconds" if valid_scrape_timeout(value) => {}
            "user-agent" => {}
            "connection" if value.eq_ignore_ascii_case("close") => {}
            "content-length" if value == "0" => {}
            _ => return Err(RequestError::Malformed),
        }
    }
    if !host {
        return Err(RequestError::Malformed);
    }
    Ok(ParsedRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        accepts_openmetrics,
    })
}

fn parse_accept(value: &str) -> Result<bool, RequestError> {
    if value.len() > MAX_ACCEPT_BYTES {
        return Err(RequestError::Malformed);
    }
    let mut accepts_openmetrics = false;
    for media_range in value.split(',') {
        let mut sections = media_range.split(';');
        let media_type = sections.next().map(str::trim).unwrap_or_default();
        if media_type.is_empty() {
            return Err(RequestError::Malformed);
        }
        let desired =
            media_type.eq_ignore_ascii_case("application/openmetrics-text") || media_type == "*/*";
        let mut nonzero_quality = true;
        let mut saw_quality = false;
        for parameter in sections {
            let (name, parameter_value) = parameter
                .trim()
                .split_once('=')
                .ok_or(RequestError::Malformed)?;
            let name = name.trim();
            let parameter_value = parameter_value.trim();
            if !valid_token(name) || !valid_token(parameter_value) {
                return Err(RequestError::Malformed);
            }
            if name.eq_ignore_ascii_case("q") {
                if saw_quality {
                    return Err(RequestError::Malformed);
                }
                saw_quality = true;
                nonzero_quality = parse_quality(parameter_value)?;
            }
        }
        accepts_openmetrics |= desired && nonzero_quality;
    }
    Ok(accepts_openmetrics)
}

fn valid_accept_encoding(value: &str) -> bool {
    if value.len() > MAX_ACCEPT_ENCODING_BYTES {
        return false;
    }
    value.split(',').all(|coding| {
        let mut sections = coding.split(';');
        let Some(name) = sections.next().map(str::trim) else {
            return false;
        };
        if !valid_token(name) {
            return false;
        }
        let mut saw_quality = false;
        sections.all(|parameter| {
            let Some((parameter_name, parameter_value)) = parameter.trim().split_once('=') else {
                return false;
            };
            if !parameter_name.trim().eq_ignore_ascii_case("q") || saw_quality {
                return false;
            }
            saw_quality = true;
            parse_quality(parameter_value.trim()).is_ok()
        })
    })
}

fn valid_scrape_timeout(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_SCRAPE_TIMEOUT_BYTES {
        return false;
    }
    let mut sections = value.split('.');
    let integer = sections.next().unwrap_or_default();
    let fraction = sections.next();
    if sections.next().is_some()
        || integer.is_empty()
        || !integer.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.is_some_and(|digits| {
            digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit())
        })
    {
        return false;
    }
    value
        .parse::<f64>()
        .is_ok_and(|seconds| seconds.is_finite() && seconds > 0.0)
}

fn parse_quality(value: &str) -> Result<bool, RequestError> {
    match value.split_once('.') {
        None if value == "0" => Ok(false),
        None if value == "1" => Ok(true),
        Some(("0", fraction))
            if fraction.len() <= 3 && fraction.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            Ok(fraction.bytes().any(|byte| byte != b'0'))
        }
        Some(("1", fraction))
            if fraction.len() <= 3 && fraction.bytes().all(|byte| byte == b'0') =>
        {
            Ok(true)
        }
        _ => Err(RequestError::Malformed),
    }
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponseBuildError {
    TooLarge,
}

fn openmetrics_response(maximum: usize, body: &str) -> Result<Vec<u8>, ResponseBuildError> {
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/openmetrics-text; version=1.0.0; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        body.len()
    );
    let length = header
        .len()
        .checked_add(body.len())
        .ok_or(ResponseBuildError::TooLarge)?;
    if length > maximum {
        return Err(ResponseBuildError::TooLarge);
    }
    let mut response = Vec::with_capacity(length);
    response.extend_from_slice(header.as_bytes());
    response.extend_from_slice(body.as_bytes());
    Ok(response)
}

fn bounded_response(
    maximum: usize,
    status: u16,
    reason: &str,
    body: &str,
) -> Result<Vec<u8>, NetworkError> {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    if response.len() > maximum {
        return Err(NetworkError::InvalidConfiguration);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panicked_handler_marks_listener_failed_without_another_accept() {
        let worker = thread::spawn(|| panic!("injected handler panic"));
        while !worker.is_finished() {
            thread::yield_now();
        }
        let workers = Mutex::new(vec![worker]);
        let state = ServiceState::new(ServiceLifecycle::Ready);
        let status = AtomicU8::new(LISTENER_RUNNING);

        assert!(reap_or_fail(&workers, &state, &status));
        assert_eq!(status.load(Ordering::Acquire), LISTENER_FAILED);
        assert_eq!(
            state.lifecycle().expect("lifecycle"),
            ServiceLifecycle::Poisoned
        );
    }

    #[test]
    fn parser_accepts_only_bounded_get_shape() {
        let parsed = parse_request(
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAccept: application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.9,text/plain;version=0.0.4;q=0.3\r\nAccept-Encoding: gzip\r\nX-Prometheus-Scrape-Timeout-Seconds: 10.000\r\nConnection: close\r\n\r\n",
        )
        .expect("valid request");
        assert_eq!(parsed.method, "GET");
        assert_eq!(parsed.path, "/metrics");
        assert!(parsed.accepts_openmetrics);

        for malformed in [
            &b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n"[..],
            &b"GET /metrics HTTP/1.1\r\n\r\n"[..],
            &b"GET /metrics HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"[..],
            &b"GET /metrics HTTP/1.1\r\nHost: a\r\nAuthorization: secret\r\n\r\n"[..],
            &b"GET /metrics HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip;q=2\r\n\r\n"[..],
            &b"GET /metrics HTTP/1.1\r\nHost: a\r\nX-Prometheus-Scrape-Timeout-Seconds: NaN\r\n\r\n"[..],
            &b"GET /metrics HTTP/1.1\r\nHost: a\r\nX-Prometheus-Scrape-Timeout-Seconds: 0\r\n\r\n"[..],
            &b"GET /metrics HTTP/1.1\nHost: a\n\n"[..],
        ] {
            assert_eq!(parse_request(malformed), Err(RequestError::Malformed));
        }

        for rejected in [
            &b"GET /metrics HTTP/1.1\r\nHost: a\r\nAccept: application/openmetrics-text;q=0\r\n\r\n"[..],
            &b"GET /metrics HTTP/1.1\r\nHost: a\r\nAccept: */*;q=0,text/plain;q=1\r\n\r\n"[..],
        ] {
            assert!(!parse_request(rejected)
                .expect("syntactically valid request")
                .accepts_openmetrics);
        }
    }

    #[test]
    fn response_bound_is_checked_before_any_bytes_are_returned() {
        assert!(openmetrics_response(4_096, "# EOF\n").is_ok());
        assert!(matches!(
            openmetrics_response(128, &"x".repeat(128)),
            Err(ResponseBuildError::TooLarge)
        ));
    }
}
