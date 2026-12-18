//! Meter the Postgres wire as it crosses the upgraded channel (ADR 0063 §3).
//! Admission happens before the upgrade. This counter never cuts a session.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) struct CountedIo<T> {
    pub(super) inner: T,
    pub(super) count: Arc<dyn Fn(usize) + Send + Sync>,
}

impl<T: AsyncRead + Unpin> AsyncRead for CountedIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let n = buf.filled().len() - before;
        if n != 0 {
            (self.count)(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for CountedIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        if n != 0 {
            (self.count)(n);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        if n != 0 {
            (self.count)(n);
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::task::Waker;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    fn pair() -> (
        CountedIo<DuplexStream>,
        DuplexStream,
        Arc<Mutex<Vec<usize>>>,
    ) {
        let (inner, peer) = duplex(3);
        let counts = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&counts);
        let count = Arc::new(move |n| log.lock().unwrap().push(n));
        (CountedIo { inner, count }, peer, counts)
    }

    #[tokio::test]
    async fn only_new_read_bytes_count_even_with_a_prefilled_buffer() {
        let (mut io, mut peer, counts) = pair();
        let mut cx = Context::from_waker(Waker::noop());
        let mut data = [0; 8];
        let mut buf = ReadBuf::new(&mut data);
        buf.put_slice(b"old");
        assert!(Pin::new(&mut io).poll_read(&mut cx, &mut buf).is_pending());
        peer.write_all(b"xy").await.unwrap();
        std::future::poll_fn(|cx| Pin::new(&mut io).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"oldxy");
        peer.shutdown().await.unwrap();
        assert_eq!(io.read(&mut data).await.unwrap(), 0);
        assert_eq!(*counts.lock().unwrap(), [2]);
    }

    #[tokio::test]
    async fn read_errors_propagate_without_charging() {
        struct Broken;
        impl AsyncRead for Broken {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        }
        let mut io = CountedIo {
            inner: Broken,
            count: Arc::new(|_| panic!("charged a failed read")),
        };
        let error = io.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn partial_writes_and_vectors_count_once_and_failed_writes_count_nothing() {
        let (mut io, mut peer, counts) = pair();
        assert_eq!(io.is_write_vectored(), peer.is_write_vectored());
        assert_eq!(io.write(b"abcd").await.unwrap(), 3);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut io).poll_write(&mut cx, b"d").is_pending());
        let bufs = [IoSlice::new(b"d"), IoSlice::new(b"efg")];
        assert!(
            Pin::new(&mut io)
                .poll_write_vectored(&mut cx, &bufs)
                .is_pending()
        );
        let mut data = [0; 3];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"abc");
        assert_eq!(io.write_vectored(&bufs).await.unwrap(), 3);
        io.flush().await.unwrap();
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"def");
        io.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut data).await.unwrap(), 0);
        drop(peer);
        assert!(io.write(b"x").await.is_err());
        assert!(io.write_vectored(&bufs).await.is_err());
        assert_eq!(*counts.lock().unwrap(), [3, 3]);
    }
}
