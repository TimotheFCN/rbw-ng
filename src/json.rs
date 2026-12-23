use crate::prelude::*;

use std::time::Duration;

// The most of an answer that rbw reads, unpacked, so that a server, or
// whoever answers in its place, can't fill the memory. The largest answer is
// a sync's, with the whole vault. An entry takes from 1 to a few KB of it,
// and the longest notes that Bitwarden takes 10 KB, so this is room for over
// 100,000 entries of 5 KB, many times the vaults of large organizations.
const ANSWER_LIMIT: usize = 512 * 1024 * 1024;

// How long an answer may take, for the requests whose timeout is only for
// each read of it: a server that sends one byte now and then would otherwise
// hold a login or a sync, and all that wait for it, forever. The answer has
// a minute to get going, then has to come at 1 KB/s on average, which the
// slowest connections that still work do. A large vault, of 5 MB, takes over
// ten minutes at 8 KB/s, so a limit of a few minutes would be too short; an
// hour ends even an answer that is slow on purpose.
const GRACE: Duration = Duration::from_secs(60);
const SLOWEST: u64 = 1024;
const LONGEST: Duration = Duration::from_secs(60 * 60);

fn time_for(received: usize) -> Duration {
    let received = u64::try_from(received).unwrap_or(u64::MAX);
    (GRACE + Duration::from_secs(received / SLOWEST)).min(LONGEST)
}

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
        parse(&read_async(self, ANSWER_LIMIT, time_for).await?)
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
    timeout: Duration,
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

// `time_for` is how long the answer may have taken once so many of its bytes
// are there.
async fn read_async(
    mut res: reqwest::Response,
    limit: usize,
    time_for: impl Fn(usize) -> Duration,
) -> Result<Vec<u8>> {
    let start = tokio::time::Instant::now();
    let mut bytes = vec![];
    while let Some(chunk) =
        tokio::time::timeout_at(start + time_for(bytes.len()), res.chunk())
            .await
            .map_err(|_| Error::AnswerTooSlow)?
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
            .enable_time()
            .build()
            .unwrap();
        for (limit, fits) in [(len, true), (len + 1, true), (len - 1, false)]
        {
            let blocking =
                read(response(CHUNKS).into(), limit, Duration::from_secs(60));
            let not_blocking = runtime.block_on(read_async(
                response(CHUNKS).into(),
                limit,
                time_for,
            ));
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

    // a body that never ends, with a byte every 10 ms
    struct Trickle(std::pin::Pin<Box<tokio::time::Sleep>>);

    impl http_body::Body for Trickle {
        type Data = axum::body::Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<
            Option<std::io::Result<http_body::Frame<Self::Data>>>,
        > {
            use std::future::Future as _;

            std::task::ready!(self.0.as_mut().poll(cx));
            self.0 = Box::pin(tokio::time::sleep(Duration::from_millis(10)));
            std::task::Poll::Ready(Some(Ok(http_body::Frame::data(
                " ".into(),
            ))))
        }
    }

    #[tokio::test]
    async fn an_answer_that_trickles_in_is_given_up() {
        let trickle =
            Trickle(Box::pin(tokio::time::sleep(Duration::default())));
        let res = axum::http::Response::new(Body::wrap(trickle));
        let error = tokio::time::timeout(
            Duration::from_secs(30),
            read_async(res.into(), ANSWER_LIMIT, |received| {
                assert!(received < 1000, "goes on");
                Duration::from_millis(200)
            }),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(matches!(error, Error::AnswerTooSlow), "{error:?}");
        assert_eq!(
            crate::error::code(&error.into()),
            crate::protocol::ErrorCode::Network
        );
    }

    #[test]
    fn a_large_vault_on_a_slow_connection_is_in_time() {
        const MB: u64 = 1024 * 1024;
        let in_time = |size: u64, speed: u64| {
            // at every moment, the time for the bytes that came by then
            (0..=size / speed).all(|seconds| {
                let received = usize::try_from(seconds * speed).unwrap();
                time_for(received) >= Duration::from_secs(seconds)
            })
        };
        assert!(in_time(5 * MB, 2 * 1024));
        assert!(in_time(50 * MB, 16 * 1024));
        assert!(in_time(500 * MB, 200 * 1024));
        assert!(!in_time(5 * MB, 100));
        assert_eq!(time_for(0), GRACE);
        assert_eq!(time_for(ANSWER_LIMIT), LONGEST);
        assert_eq!(time_for(usize::MAX), LONGEST);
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
