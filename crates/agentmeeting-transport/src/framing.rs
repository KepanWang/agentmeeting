use agentmeeting_protocol::{MAX_FRAME_SIZE, WireFrame};
use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Write a length-prefixed JSON `WireFrame` and return total wire bytes written.
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &WireFrame) -> Result<usize> {
    let payload = serde_json::to_vec(frame).context("serialize wire frame")?;
    if payload.len() > MAX_FRAME_SIZE {
        bail!(
            "wire frame exceeds max size ({} > {})",
            payload.len(),
            MAX_FRAME_SIZE
        );
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_bytes).await.context("write frame length")?;
    writer.write_all(&payload).await.context("write frame payload")?;
    writer.flush().await.context("flush frame")?;
    Ok(4 + payload.len())
}

/// Read a length-prefixed JSON `WireFrame` and return `(frame, total_bytes_read)`.
/// Returns `Ok(None)` on clean EOF.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<(WireFrame, usize)>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("read frame length"),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_SIZE {
        bail!("invalid wire frame length: {len}");
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await.context("read frame payload")?;
    let frame: WireFrame = serde_json::from_slice(&buf).context("deserialize wire frame")?;
    Ok(Some((frame, 4 + len)))
}
