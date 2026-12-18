// Ported and adapted from cfal/shoes (MIT License)
// Copyright (c) 2021-2023 Alex Lau <github@alau.ca>

use std::net::IpAddr;

const MAX_HEADERS: usize = 128;

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) enum HttpInspection {
    NeedMore,
    Finished(Option<String>),
}

#[derive(Default)]
pub(crate) struct HttpProbe {
    scanned: usize,
    line_start: usize,
    request_line_complete: bool,
    method_end: Option<usize>,
    #[cfg(test)]
    work: ProbeWork,
}

#[cfg(test)]
#[derive(Default)]
struct ProbeWork {
    scanned_bytes: usize,
    request_line_parses: usize,
    head_parses: usize,
}

impl HttpProbe {
    pub(crate) fn inspect(&mut self, prefix: &[u8]) -> HttpInspection {
        for index in self.scanned..prefix.len() {
            #[cfg(test)]
            {
                self.work.scanned_bytes += 1;
            }
            let byte = prefix[index];
            if (index > 0 && prefix[index - 1] == b'\r' && byte != b'\n')
                || (byte == b'\n' && (index == 0 || prefix[index - 1] != b'\r'))
                || (byte.is_ascii_control() && !matches!(byte, b'\r' | b'\n' | b'\t'))
            {
                return HttpInspection::Finished(None);
            }
            if !self.request_line_complete {
                if !byte.is_ascii() {
                    return HttpInspection::Finished(None);
                }
                if let Some(method_end) = self.method_end {
                    if index == method_end + 1 && !matches!(byte, b'/' | b'*') {
                        return HttpInspection::Finished(None);
                    }
                } else if byte == b' ' {
                    if !is_valid_http_token(&prefix[..index]) {
                        return HttpInspection::Finished(None);
                    }
                    self.method_end = Some(index);
                }
            }
            if byte != b'\n' {
                continue;
            }
            let end = index + 1;
            if !self.request_line_complete {
                #[cfg(test)]
                {
                    self.work.request_line_parses += 1;
                }
                if !parse_request_line(&prefix[..end]) {
                    return HttpInspection::Finished(None);
                }
                self.request_line_complete = true;
            } else if end - self.line_start == 2 {
                #[cfg(test)]
                {
                    self.work.head_parses += 1;
                }
                return HttpInspection::Finished(parse_host(&prefix[..end]));
            }
            self.line_start = end;
        }
        self.scanned = prefix.len();
        HttpInspection::NeedMore
    }
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_valid_http_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().copied().all(is_http_tchar)
}

fn parse_request_line(line_with_crlf: &[u8]) -> bool {
    let Some(line_bytes) = line_with_crlf.strip_suffix(b"\r\n") else {
        return false;
    };
    let Ok(line) = std::str::from_utf8(line_bytes) else {
        return false;
    };
    let mut parts = line.split(' ');
    let Some(method) = parts.next() else {
        return false;
    };
    let Some(target) = parts.next() else {
        return false;
    };
    let Some(version) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    if !is_valid_http_token(method.as_bytes()) || method == "CONNECT" {
        return false;
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return false;
    }
    match target {
        "*" => method == "OPTIONS",
        path => valid_origin_form(path),
    }
}

fn valid_origin_form(target: &str) -> bool {
    if !target.starts_with('/') {
        return false;
    }
    let mut bytes = target.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&byte) {
            return false;
        }
    }
    true
}

fn parse_host(bytes: &[u8]) -> Option<String> {
    let head = std::str::from_utf8(bytes).ok()?;
    let (request_line, rest) = head.split_once("\r\n")?;
    if !parse_request_line(format!("{request_line}\r\n").as_bytes()) {
        return None;
    }

    let mut header_count = 0usize;
    let mut host_value: Option<&str> = None;

    for line in rest.split("\r\n") {
        if line.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if !is_valid_http_token(name.as_bytes()) {
            return None;
        }
        if value
            .bytes()
            .any(|b| b.is_ascii_control() && b != b'\t' || !b.is_ascii())
        {
            return None;
        }
        if name.eq_ignore_ascii_case("host") {
            if host_value.is_some() {
                return None;
            }
            host_value = Some(value);
        }
    }

    let authority = host_value?.trim_matches([' ', '\t']);
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.starts_with('[')
    {
        return None;
    }

    let host = if let Some((h, port)) = authority.rsplit_once(':') {
        if h.contains(':') || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let _: u16 = port.parse().ok()?;
        h
    } else {
        authority
    };

    let name = host.strip_suffix('.').unwrap_or(host);
    if !is_valid_dns_hostname(name) {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

pub(crate) fn is_valid_dns_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.ends_with('.') || name.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    let mut last_label = "";
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if (last_label.starts_with("0x") || last_label.starts_with("0X"))
        && last_label.len() > 2
        && last_label[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fragmented(bytes: &[u8], chunk_size: usize) -> HttpInspection {
        let mut probe = HttpProbe::default();
        let mut result = HttpInspection::NeedMore;
        for end in (chunk_size..bytes.len())
            .step_by(chunk_size)
            .chain([bytes.len()])
        {
            result = probe.inspect(&bytes[..end]);
            if matches!(result, HttpInspection::Finished(_)) {
                break;
            }
        }
        result
    }

    fn inspect(bytes: &[u8]) -> Option<String> {
        let expected = HttpProbe::default().inspect(bytes);
        for split in 0..=bytes.len() {
            let mut probe = HttpProbe::default();
            let mut result = probe.inspect(&bytes[..split]);
            if matches!(result, HttpInspection::NeedMore) {
                result = probe.inspect(bytes);
            }
            assert_eq!(result, expected, "split {split}: {bytes:?}");
        }
        for chunk_size in [1, 3, 17] {
            assert_eq!(
                fragmented(bytes, chunk_size),
                expected,
                "chunk {chunk_size}: {bytes:?}"
            );
        }
        match expected {
            HttpInspection::Finished(name) => name,
            HttpInspection::NeedMore => panic!("expected completed inspection: {bytes:?}"),
        }
    }

    #[test]
    fn origin_form_and_options_use_one_valid_host() {
        for line in [
            "GET / HTTP/1.0",
            "POST /path?q=yes HTTP/1.1",
            "GET /a%20b/%2F?q=%FF&next=/a?b HTTP/1.1",
            "GET /a%2fb?q=%ff HTTP/1.1",
            "GET /AZaz09-._~!$&'()*+,;=:@/? HTTP/1.1",
            "CUSTOM / HTTP/1.1",
            "OPTIONS * HTTP/1.1",
        ] {
            for host in [
                "example.com",
                "ExAmPlE.CoM.",
                "example.com:8080",
                "example.com.:0",
            ] {
                let request = format!("{line}\r\nhOsT:\t {host}\t \r\nOther: ok\r\n\r\nbody");
                assert_eq!(inspect(request.as_bytes()).as_deref(), Some("example.com"));
            }
        }
    }

    #[test]
    fn invalid_or_ambiguous_heads_are_misses() {
        for headers in [
            "",
            "Host: \r\n",
            "Host: example.com\r\nHost: example.com\r\n",
            "Host: example.com\r\nhost: other.example\r\n",
            "Host: example.com,other.example\r\n",
            "Host: user@example.com\r\n",
            "Host: example.com/path\r\n",
            "Host: example.com?x\r\n",
            "Host: example.com#x\r\n",
            "Host: example.com..\r\n",
            "Host: example.com:+80\r\n",
            "Host: example.com:65536\r\n",
            "Host: example.com:abc\r\n",
            "Host: example.com:\r\n",
            "Host: 192.0.2.1\r\n",
            "Host: 192.0.2.1.:80\r\n",
            "Host: 127.1\r\n",
            "Host: 0177.0.0.1\r\n",
            "Host: 0x7f000001\r\n",
            "Host: example.0x1f\r\n",
            "Host: [::1]\r\n",
            "Host: [::1]:80\r\n",
            "Host: ::1\r\n",
            "Host: \u{e9}.example\r\n",
            "Host : example.com\r\n",
            "Host: example.com\r\n folded: value\r\n",
            "Host: example.com\r\nBad header: x\r\n",
            "Host: example.com\r\nMissing colon\r\n",
            "Host: example.com\r\nBad: \0\r\n",
        ] {
            let request = format!("GET / HTTP/1.1\r\n{headers}\r\n");
            assert_eq!(inspect(request.as_bytes()), None, "{headers:?}");
        }
        for line in [
            "CONNECT proxy.example:80 HTTP/1.1",
            "CONNECT / HTTP/1.1",
            "GET http://example.com/ HTTP/1.1",
            "GET https://example.com/ HTTP/1.1",
            "GET * HTTP/1.1",
            "GET /#fragment HTTP/1.1",
            "GET /bad\\path HTTP/1.1",
            "GET /bad%zz HTTP/1.1",
            "GET /bad% HTTP/1.1",
            "GET /bad%2 HTTP/1.1",
            "GET /bad|path HTTP/1.1",
            "GET /bad[path] HTTP/1.1",
            "GET /bad{path} HTTP/1.1",
            "GET /path?q=%zz HTTP/1.1",
            "GET /path?q=\\ HTTP/1.1",
            "GET / HTTP/2.0",
            "GET / HTTP/1.2",
            "GET / HTTP/0.9",
            "GET /",
            "BAD(METHOD / HTTP/1.1",
            "",
        ] {
            let request = format!("{line}\r\nHost: example.com\r\n\r\n");
            assert_eq!(inspect(request.as_bytes()), None, "{line:?}");
        }
        for request in [
            &b"GET / HTTP/1.1\nHost: example.com\n\n"[..],
            &b"GET / HTTP/1.1\r\nHost: example.com\rwrong\r\n\r\n"[..],
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            &b"SSH-2.0\r\n"[..],
        ] {
            assert_eq!(inspect(request), None);
        }
    }

    #[test]
    fn header_count_is_bounded_and_duplicates_are_not_hidden() {
        for count in [127, 128, 129] {
            let mut request = "GET / HTTP/1.1\r\nHost: example.com\r\n".to_owned();
            request.push_str(&"X: y\r\n".repeat(count - 1));
            request.push_str("\r\n");
            assert_eq!(inspect(request.as_bytes()).is_some(), count <= MAX_HEADERS);
        }
        for duplicate_at in [MAX_HEADERS - 1, MAX_HEADERS, MAX_HEADERS + 1] {
            let mut request = "GET / HTTP/1.1\r\nHost: example.com\r\n".to_owned();
            request.push_str(&"X: y\r\n".repeat(duplicate_at - 2));
            request.push_str("hOsT: other.example\r\n\r\n");
            assert_eq!(inspect(request.as_bytes()), None, "header {duplicate_at}");
        }
    }

    #[test]
    fn tiny_fragments_advance_the_scan_without_reparsing_the_head() {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: example.com\r\nX: {}\r\n\r\n",
            "a".repeat(60000)
        );
        let request_line_end = request.find("\r\n").unwrap() + 2;
        let mut probe = HttpProbe::default();
        for end in 1..request.len() {
            assert!(matches!(
                probe.inspect(&request.as_bytes()[..end]),
                HttpInspection::NeedMore
            ));
            assert_eq!(probe.scanned, end);
            assert_eq!(probe.work.scanned_bytes, end);
            assert_eq!(
                probe.work.request_line_parses,
                usize::from(end >= request_line_end)
            );
            assert_eq!(probe.work.head_parses, 0);
        }
        assert!(matches!(
            probe.inspect(request.as_bytes()),
            HttpInspection::Finished(Some(_))
        ));
        assert_eq!(probe.work.scanned_bytes, request.len());
        assert_eq!(probe.work.request_line_parses, 1);
        assert_eq!(probe.work.head_parses, 1);
    }
}
