use hyper::{
    Method, Request,
    http::{HeaderMap, HeaderValue, header::AUTHORIZATION},
};
use std::io::{self, Read};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A shared invitation for ordinary log submissions (§10.1). Keep this
/// separate from signing keys, TLS credentials and the public profile.
pub struct SubmissionToken(Zeroizing<[u8; 64]>);

impl SubmissionToken {
    /// Read 32 random bytes encoded as lowercase hexadecimal, optionally
    /// terminated by a single LF. Bound even a non-seekable input.
    pub fn read(input: impl Read) -> io::Result<Self> {
        let mut buf = Zeroizing::new(Vec::with_capacity(66));
        input.take(66).read_to_end(&mut buf)?;
        let raw = buf.strip_suffix(b"\n").unwrap_or(&buf);
        if raw.len() != 64 || !raw.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "expected 64 lowercase hex digits in submission token file",
            ));
        }
        let mut key = Zeroizing::new([0; 64]);
        key.copy_from_slice(raw);
        Ok(Self(key))
    }

    /// Apply only to the relative submission request before the endpoint
    /// adds its configured HTTPS base path.
    pub fn attach<B>(&self, request: &mut Request<B>) {
        if request.method() == Method::POST && request.uri() == "/submit/event" {
            let mut buf = Zeroizing::new([0; 71]);
            buf[..7].copy_from_slice(b"Bearer ");
            buf[7..].copy_from_slice(self.0.as_slice());
            let mut header = HeaderValue::from_bytes(buf.as_slice()).expect("hex token");
            header.set_sensitive(true);
            request.headers_mut().insert(AUTHORIZATION, header);
        }
    }

    /// Reject duplicate credentials, including two identical fields.
    pub fn accepts(&self, headers: &HeaderMap) -> bool {
        let mut fields = headers.get_all(AUTHORIZATION).iter();
        let Some(field) = fields.next() else {
            return false;
        };
        let Some((scheme, value)) = field.as_bytes().split_at_checked(7) else {
            return false;
        };
        fields.next().is_none()
            && scheme.eq_ignore_ascii_case(b"Bearer ")
            && bool::from(self.0.as_slice().ct_eq(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_submit_receives_the_sensitive_header() {
        let token = SubmissionToken::read(&[b'a'; 64][..]).unwrap();
        for (method, path, send) in [
            ("POST", "/submit/event", true),
            ("POST", "/cosign", false),
            ("GET", "/checkpoint", false),
            ("GET", "/submit/event", false),
            ("POST", "/submit/event?other", false),
        ] {
            let mut req = Request::builder()
                .method(method)
                .uri(path)
                .body(())
                .unwrap();
            token.attach(&mut req);
            assert_eq!(token.accepts(req.headers()), send);
            assert_eq!(req.headers().contains_key(AUTHORIZATION), send);
            if send {
                let value = req.headers()[AUTHORIZATION].clone();
                assert!(value.is_sensitive());
                req.headers_mut().append(AUTHORIZATION, value);
                assert!(!token.accepts(req.headers()));
            }
        }
    }

    #[test]
    fn bounded_exact_token_file() {
        let mut valid = vec![b'b'; 64];
        assert!(SubmissionToken::read(&valid[..63]).is_err());
        valid.push(b'\n');
        assert!(SubmissionToken::read(valid.as_slice()).is_ok());
        valid.push(b'\n');
        assert!(SubmissionToken::read(valid.as_slice()).is_err());
        valid[0] = b'B';
        assert!(SubmissionToken::read(&valid[..64]).is_err());
        let mut long = io::Cursor::new([b'a'; 1024]);
        assert!(SubmissionToken::read(&mut long).is_err());
        assert_eq!(long.position(), 66);
    }
}
