//! Проверка выбранного сервера: реальный TLS-запрос через туннель.

use super::{outbound, tls};
use crate::model::{Server, Settings};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PROBE_HOST: &str = "example.com";
const PROBE_PORT: u16 = 443;

/// Открыть соединение через сервер (минуя правила direct) и пройти TLS.
/// Возвращает задержку в миллисекундах. Ошибка содержит этап, на котором всё встало.
pub async fn probe(server: &Server, settings: &Settings) -> Result<u64, String> {
    let started = Instant::now();
    let fut = async {
        let stream = outbound::open_force(server, PROBE_HOST, PROBE_PORT, settings).await?;
        let mut tls = tls::wrap(stream, PROBE_HOST, true, &[]).await?;
        tls.write_all(
            b"HEAD / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Vetra\r\nConnection: close\r\n\r\n",
        )
        .await
        .map_err(|e| format!("запрос через туннель: {e}"))?;
        let mut head = [0u8; 64];
        let n = tls
            .read(&mut head)
            .await
            .map_err(|e| format!("ответ через туннель: {e}"))?;
        if n == 0 {
            return Err("сервер закрыл соединение без ответа".to_string());
        }
        if !head[..n].starts_with(b"HTTP/") {
            return Err(format!(
                "неожиданный ответ: {}",
                String::from_utf8_lossy(&head[..n]).trim()
            ));
        }
        Ok::<(), String>(())
    };

    tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .map_err(|_| format!("таймаут проверки {PROBE_HOST}:{PROBE_PORT}"))??;

    Ok(started.elapsed().as_millis() as u64)
}
