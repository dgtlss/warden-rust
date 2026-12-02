use std::{path::Path, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
};

pub(crate) struct Output {
    pub code: i32,
    pub stdout: Vec<u8>,
    /// Bounded standard error. Never copied into reports: it can contain registry credentials.
    pub stderr: Vec<u8>,
}

async fn read_limited(stream: impl AsyncRead + Unpin, limit: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    stream
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| "Could not read scanner output.")?;
    if bytes.len() as u64 > limit {
        return Err("Scanner output exceeded the safety limit.".into());
    }
    Ok(bytes)
}

pub(crate) async fn run(
    program: &str,
    args: &[&str],
    root: &Path,
    timeout: Duration,
) -> Result<Output, String> {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            format!(
                "Could not start {program}: {}. Check that it is installed and on PATH.",
                e.kind()
            )
        })?;
    let stdout = child.stdout.take().expect("stdout was piped");
    let stderr = child.stderr.take().expect("stderr was piped");
    let result = tokio::time::timeout(timeout, async {
        tokio::try_join!(
            read_limited(stdout, 16 * 1024 * 1024),
            read_limited(stderr, 1024 * 1024),
            async {
                child
                    .wait()
                    .await
                    .map_err(|_| "Could not wait for scanner.".to_string())
            }
        )
    })
    .await;
    match result {
        Ok(Ok((stdout, stderr, status))) => Ok(Output {
            stdout,
            stderr,
            code: status.code().ok_or("Scanner was terminated by a signal.")?,
        }),
        other => {
            let _ = child.kill().await;
            match other {
                Err(_) => Err(format!(
                    "{program} exceeded its {} second timeout.",
                    timeout.as_secs()
                )),
                Ok(Err(error)) => Err(error),
                Ok(Ok(_)) => unreachable!(),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn enforces_timeout_and_output_limits() {
        let error = run("sleep", &["5"], Path::new("."), Duration::from_millis(20))
            .await
            .err()
            .unwrap();
        assert!(error.contains("timeout"));
        assert!(read_limited(&b"12345"[..], 4).await.is_err());
    }
}
