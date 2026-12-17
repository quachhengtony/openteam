use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;
use std::fs::File;
use std::io::Write;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

pub type SharedLog = Arc<Mutex<File>>;

pub fn open_shared_log(path: &str) -> std::io::Result<SharedLog> {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    Ok(Arc::new(Mutex::new(file)))
}

pub fn log_line(log: &SharedLog, line: &str) {
    if let Ok(mut f) = log.lock() {
        let _ = writeln!(f, "{line}");
    }
}

pin_project! {
    /// Wraps a body and tees every data frame to the shared log as it streams through,
    /// without buffering — so forwarding isn't delayed and never-ending streams (e.g. SSE)
    /// are still logged live instead of hanging until the body completes.
    pub struct LoggingBody<B> {
        #[pin]
        inner: B,
        log: SharedLog,
        logged_any: bool,
    }
}

impl<B> LoggingBody<B> {
    pub fn new(inner: B, log: SharedLog) -> Self {
        Self {
            inner,
            log,
            logged_any: false,
        }
    }
}

impl<B> Body for LoggingBody<B>
where
    B: Body<Data = Bytes>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let poll = this.inner.poll_frame(cx);

        match &poll {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if let Ok(mut f) = this.log.lock() {
                        let _ = f.write_all(data);
                    }
                    *this.logged_any = true;
                }
            }
            Poll::Ready(None) => {
                if *this.logged_any {
                    if let Ok(mut f) = this.log.lock() {
                        let _ = writeln!(f);
                    }
                    *this.logged_any = false;
                }
            }
            _ => {}
        }

        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
