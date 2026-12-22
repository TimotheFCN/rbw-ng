use crate::prelude::*;

// The most of an answer that rbw reads, unpacked, so that a server, or
// whoever answers in its place, can't fill the memory. The largest answer is
// a sync's, with the whole vault. An entry takes from 1 to a few KB of it,
// and the longest notes that Bitwarden takes 10 KB, so this is room for over
// 100,000 entries of 5 KB, many times the vaults of large organizations.
const ANSWER_LIMIT: usize = 512 * 1024 * 1024;

pub trait DeserializeJsonWithPath {
    fn json_with_path<T: serde::de::DeserializeOwned>(self) -> Result<T>;
}

impl DeserializeJsonWithPath for String {
    fn json_with_path<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        parse(self.as_bytes())
    }
}

impl DeserializeJsonWithPath for reqwest::blocking::Response {
    fn json_with_path<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        parse(&read(self, ANSWER_LIMIT, crate::api::REQUEST_TIMEOUT)?)
    }
}

pub trait DeserializeJsonWithPathAsync {
    #[allow(async_fn_in_trait)]
    async fn json_with_path<T: serde::de::DeserializeOwned>(
        self,
    ) -> Result<T>;
}

impl DeserializeJsonWithPathAsync for reqwest::Response {
    async fn json_with_path<T: serde::de::DeserializeOwned>(
        self,
    ) -> Result<T> {
        parse(&read_async(self, ANSWER_LIMIT).await?)
    }
}

fn parse<T: serde::de::DeserializeOwned>(json: &[u8]) -> Result<T> {
    let jd = &mut serde_json::Deserializer::from_slice(json);
    serde_path_to_error::deserialize(jd)
        .map_err(|source| Error::Json { source })
}

// `timeout` is for all of it: the client's own is for each part.
fn read(
    mut res: reqwest::blocking::Response,
    limit: usize,
    timeout: std::time::Duration,
) -> Result<Vec<u8>> {
    let mut answer = Answer {
        bytes: vec![],
        limit,
        too_large: false,
        deadline: std::time::Instant::now() + timeout,
    };
    match res.copy_to(&mut answer) {
        Ok(_) => Ok(answer.bytes),
        Err(_) if answer.too_large => Err(Error::AnswerTooLarge { limit }),
        Err(source) => Err(Error::Reqwest { source }),
    }
}

async fn read_async(
    mut res: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|source| Error::Reqwest { source })?
    {
        if chunk.len() > limit - bytes.len() {
            return Err(Error::AnswerTooLarge { limit });
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

struct Answer {
    bytes: Vec<u8>,
    limit: usize,
    too_large: bool,
    deadline: std::time::Instant,
}

impl std::io::Write for Answer {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        if chunk.len() > self.limit - self.bytes.len() {
            self.too_large = true;
            return Err(std::io::Error::other("too large"));
        }
        if std::time::Instant::now() > self.deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use reqwest::Body;
    use std::time::Duration;

    // a body that comes in several chunks
    struct Chunks(std::slice::Iter<'static, &'static str>);

    impl http_body::Body for Chunks {
        type Data = axum::body::Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<
            Option<std::io::Result<http_body::Frame<Self::Data>>>,
        > {
            std::task::Poll::Ready(
                self.0
                    .next()
                    .map(|chunk| Ok(http_body::Frame::data((*chunk).into()))),
            )
        }
    }

    fn response(
        chunks: &'static [&'static str],
    ) -> axum::http::Response<Body> {
        axum::http::Response::new(Body::wrap(Chunks(chunks.iter())))
    }

    #[test]
    fn an_answer_is_read_up_to_the_limit() {
        const CHUNKS: &[&str] = &["[\"a\",", " \"b\"", "]"];
        let len = CHUNKS.concat().len();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for (limit, fits) in [(len, true), (len + 1, true), (len - 1, false)]
        {
            let blocking =
                read(response(CHUNKS).into(), limit, Duration::from_secs(60));
            let not_blocking =
                runtime.block_on(read_async(response(CHUNKS).into(), limit));
            for read in [blocking, not_blocking] {
                match read {
                    Ok(json) => {
                        assert!(fits, "{limit}");
                        assert_eq!(
                            parse::<Vec<String>>(&json).unwrap(),
                            ["a", "b"]
                        );
                    }
                    Err(Error::AnswerTooLarge { .. }) => {
                        assert!(!fits, "{limit}");
                    }
                    Err(error) => panic!("{error:?}"),
                }
            }
        }
    }

    #[test]
    fn an_answer_cant_take_forever() {
        let error =
            read(response(&["1"]).into(), 10, Duration::ZERO).unwrap_err();
        assert_eq!(
            crate::error::code(&error.into()),
            crate::protocol::ErrorCode::Network
        );
    }

    #[test]
    fn what_an_answer_too_large_says() {
        let error = Error::AnswerTooLarge {
            limit: ANSWER_LIMIT,
        };
        assert_eq!(
            error.to_string(),
            "the server's answer is larger than 512 MiB, the most that rbw \
             reads"
        );
        assert_eq!(
            crate::error::code(&error.into()),
            crate::protocol::ErrorCode::Server { status: None }
        );
    }
}
