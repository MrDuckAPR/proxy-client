use super::{BoxStream, Stats};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;

/// Гоняет байты в обе стороны, считает трафик и закрывается по kill-сигналу.
pub async fn run(client: BoxStream, remote: BoxStream, stats: Arc<Stats>, mut kill: watch::Receiver<bool>) {
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut rr, mut rw) = tokio::io::split(remote);

    let up_stats = stats.clone();
    let down_stats = stats.clone();

    let up = async move {
        let _ = copy_count(&mut cr, &mut rw, &up_stats, true).await;
        let _ = rw.shutdown().await;
    };
    let down = async move {
        let _ = copy_count(&mut rr, &mut cw, &down_stats, false).await;
        let _ = cw.shutdown().await;
    };

    // Важно: не обрывать второе направление при half-close первого
    // (иначе HTTP-ответ может потеряться). Ждём оба EOF или kill.
    tokio::select! {
        _ = async { tokio::join!(up, down) } => {},
        _ = kill.changed() => {},
    }
}

async fn copy_count<R, W>(r: &mut R, w: &mut W, stats: &Stats, is_up: bool) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        w.flush().await?;
        if is_up {
            stats.add_up(n);
        } else {
            stats.add_down(n);
        }
    }
}
