//! Article construction with header-injection protection.

use tokio::io::{AsyncWrite, AsyncWriteExt};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ArticleError {
    #[error("header '{0}' contains forbidden characters (CR, LF, NUL or other control characters)")]
    InvalidHeader(&'static str),
    #[error("at least one newsgroup is required")]
    NoGroups,
    #[error("invalid newsgroup name")]
    InvalidGroup,
    #[error("invalid message-id")]
    InvalidMessageId,
}

/// Rejects anything that could terminate a header line or inject a new one.
#[allow(clippy::result_unit_err)]
pub fn validate_header_value(v: &str) -> Result<(), ()> {
    if v.len() > 998 || v.chars().any(|c| c.is_control()) {
        Err(())
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct Article {
    header_block: Vec<u8>,
    /// Body with CRLF line endings (e.g. a yEnc part). Not dot-stuffed.
    pub body: Vec<u8>,
    pub message_id: String,
}

impl Article {
    /// Builds an article. All values are validated against header injection.
    pub fn new(
        from: &str,
        newsgroups: &[String],
        subject: &str,
        message_id: &str,
        body: Vec<u8>,
    ) -> Result<Self, ArticleError> {
        validate_header_value(from).map_err(|_| ArticleError::InvalidHeader("From"))?;
        validate_header_value(subject).map_err(|_| ArticleError::InvalidHeader("Subject"))?;
        if newsgroups.is_empty() {
            return Err(ArticleError::NoGroups);
        }
        for g in newsgroups {
            let ok = !g.is_empty()
                && g.split('.').all(|c| {
                    !c.is_empty()
                        && c.bytes().all(|b| {
                            b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-_".contains(&b)
                        })
                });
            if !ok {
                return Err(ArticleError::InvalidGroup);
            }
        }
        let id_ok = !message_id.is_empty()
            && message_id.len() <= 250
            && message_id.matches('@').count() == 1
            && message_id
                .bytes()
                .all(|b| (0x21..0x7f).contains(&b) && b != b'<' && b != b'>');
        if !id_ok {
            return Err(ArticleError::InvalidMessageId);
        }
        // RFC 5536 makes Date mandatory; most servers add it, strict ones
        // reject the article (441) without it. Always UTC, never local time.
        let date = jiff::fmt::rfc2822::DateTimePrinter::new()
            .timestamp_to_rfc9110_string(&jiff::Timestamp::now())
            .unwrap_or_default();
        let header_block = format!(
            "From: {from}\r\nNewsgroups: {}\r\nSubject: {subject}\r\nMessage-ID: <{message_id}>\r\nDate: {date}\r\n\r\n",
            newsgroups.join(",")
        )
        .into_bytes();
        Ok(Self {
            header_block,
            body,
            message_id: message_id.to_string(),
        })
    }

    /// Total article size in bytes as transmitted (before dot-stuffing).
    pub fn size(&self) -> u64 {
        (self.header_block.len() + self.body.len()) as u64
    }

    /// Yields contiguous zero-copy slices that together form headers +
    /// dot-stuffed body + terminating `.\r\n`. For yEnc bodies (which already
    /// escape leading `.` on every line), the entire body is yielded as a
    /// single contiguous slice with zero extra copies.
    pub(crate) fn visit_dot_stuffed_slices<'a>(&'a self, mut f: impl FnMut(&'a [u8])) {
        f(&self.header_block);
        let body = &self.body;
        if !body.is_empty() {
            let mut start = 0usize;
            if body[0] == b'.' {
                f(b".");
            }
            let mut i = 0usize;
            while i + 1 < body.len() {
                let Some(rel) = body[i..body.len() - 1].iter().position(|&b| b == b'\n') else {
                    break;
                };
                let nl = i + rel;
                if body[nl + 1] == b'.' {
                    f(&body[start..=nl]);
                    f(b".");
                    start = nl + 1;
                }
                i = nl + 1;
            }
            f(&body[start..]);
            if !body.ends_with(b"\r\n") {
                f(b"\r\n");
            }
        }
        f(b".\r\n");
    }

    /// Encodes headers + dot-stuffed body + terminating `.\r\n` directly into `out`.
    pub fn encode_dot_stuffed_into(&self, out: &mut Vec<u8>) {
        out.reserve(self.header_block.len() + self.body.len() + 64);
        self.visit_dot_stuffed_slices(|slice| out.extend_from_slice(slice));
    }

    /// Writes headers + dot-stuffed body + terminating `.\r\n`.
    pub async fn write_dot_stuffed<W: AsyncWrite + Unpin>(&self, w: &mut W) -> std::io::Result<()> {
        let mut buf = Vec::new();
        self.encode_dot_stuffed_into(&mut buf);
        w.write_all(&buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn groups() -> Vec<String> {
        vec!["alt.binaries.test".to_string()]
    }

    #[test]
    fn rejects_injection() {
        assert_eq!(
            Article::new("a\r\nBcc: x", &groups(), "s", "a@b", vec![]).unwrap_err(),
            ArticleError::InvalidHeader("From")
        );
        assert_eq!(
            Article::new("a", &groups(), "s\nX: y", "a@b", vec![]).unwrap_err(),
            ArticleError::InvalidHeader("Subject")
        );
        assert_eq!(
            Article::new("a", &["alt.test,alt.other".into()], "s", "a@b", vec![]).unwrap_err(),
            ArticleError::InvalidGroup
        );
        assert_eq!(
            Article::new("a", &groups(), "s", "a>@b", vec![]).unwrap_err(),
            ArticleError::InvalidMessageId
        );
        assert_eq!(
            Article::new("a", &[], "s", "a@b", vec![]).unwrap_err(),
            ArticleError::NoGroups
        );
    }

    #[tokio::test]
    async fn dot_stuffing() {
        let a = Article::new(
            "p <p@x>",
            &groups(),
            "s",
            "id@x",
            b".start\r\nmid\r\n..two\r\n".to_vec(),
        )
        .unwrap();
        let mut out = Vec::new();
        a.write_dot_stuffed(&mut out).await.unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(
            s.ends_with("\r\n\r\n..start\r\nmid\r\n...two\r\n.\r\n"),
            "{s:?}"
        );
        assert!(s.starts_with(
            "From: p <p@x>\r\nNewsgroups: alt.binaries.test\r\nSubject: s\r\nMessage-ID: <id@x>\r\n"
        ));
    }

    #[test]
    fn dot_stuffing_edge_cases() {
        let cases: &[(&[u8], &str)] = &[
            (b"", ".\r\n"),
            (b".", "..\r\n.\r\n"),
            (b".\r\n", "..\r\n.\r\n"),
            (b"abc\n.def", "abc\n..def\r\n.\r\n"),
            (b"abc\n\n.\r\n", "abc\n\n..\r\n.\r\n"),
            (b"no-dots\r\nsecond\r\n", "no-dots\r\nsecond\r\n.\r\n"),
            (b"no-crlf", "no-crlf\r\n.\r\n"),
        ];
        for (body, expected_tail) in cases {
            let a = Article::new("p <p@x>", &groups(), "s", "id@x", body.to_vec()).unwrap();
            let mut out = Vec::new();
            a.encode_dot_stuffed_into(&mut out);
            let s = String::from_utf8(out).unwrap();
            let (_, encoded_body) = s.split_once("\r\n\r\n").unwrap();
            assert_eq!(encoded_body, *expected_tail, "body={body:?}");
        }
    }
}
