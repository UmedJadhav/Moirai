//! Mutually authenticated, bounded HTTP exposure for `OpenMetrics` snapshots.
//!
//! Course: this lesson adds only the strict request parser and response
//! builder; the TLS endpoint that drives them arrives in the next lesson.
#![expect(
    dead_code,
    reason = "course: the metrics endpoint constructs and calls these next lesson"
)]

use std::collections::BTreeSet;

const MAX_HEADER_COUNT: usize = 32;
const MAX_ACCEPT_BYTES: usize = 1_024;
const MAX_ACCEPT_ENCODING_BYTES: usize = 128;
const MAX_SCRAPE_TIMEOUT_BYTES: usize = 32;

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

#[cfg(test)]
mod tests {
    use super::*;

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
