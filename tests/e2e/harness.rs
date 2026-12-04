//! Spawns real `freenet local` and continuwuity processes in temp dirs.
use anyhow::{bail, Context, Result};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A binary from `$ENV` or PATH; fails loudly when missing.
pub fn binary(env: &str, names: &[&str]) -> PathBuf {
    if let Ok(p) = std::env::var(env) {
        return p.into();
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path) {
        for n in names {
            for cand in [dir.join(n), dir.join(format!("{n}.exe"))] {
                if cand.is_file() {
                    return cand;
                }
            }
        }
    }
    panic!("none of {names:?} found: put it on PATH or set {env} (nix develop provides it)");
}

pub struct Proc {
    child: Child,
    pub name: &'static str,
    log: PathBuf,
}

impl Proc {
    pub fn spawn(name: &'static str, mut cmd: Command, log: PathBuf) -> Result<Self> {
        let out = std::fs::File::create(&log)?;
        cmd.stdout(out.try_clone()?).stderr(out).stdin(Stdio::null());
        let child = cmd.spawn().with_context(|| format!("spawning {name}"))?;
        Ok(Self { child, name, log })
    }

    pub fn log_tail(&self) -> String {
        let s = std::fs::read_to_string(&self.log).unwrap_or_default();
        let lines: Vec<&str> = s.lines().collect();
        lines[lines.len().saturating_sub(40)..].join("\n")
    }

    fn check_alive(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            bail!("{} exited early ({status}):\n{}", self.name, self.log_tail());
        }
        Ok(())
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub async fn wait_tcp(proc: &mut Proc, port: u16) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        proc.check_alive()?;
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    bail!("{} did not listen on {port}:\n{}", proc.name, proc.log_tail())
}

pub struct Freenet {
    pub proc: Proc,
    pub url: String,
}

impl Freenet {
    pub async fn start(dir: &Path) -> Result<Self> {
        let port = free_port();
        let mut cmd = Command::new(binary("FREENET_BIN", &["freenet"]));
        cmd.arg("local").arg("--ws-api-port").arg(port.to_string());
        for (flag, sub) in [("--config-dir", "cfg"), ("--data-dir", "data"), ("--log-dir", "log")] {
            let p = dir.join("freenet").join(sub);
            std::fs::create_dir_all(&p)?;
            cmd.arg(flag).arg(p);
        }
        let mut proc = Proc::spawn("freenet", cmd, dir.join("freenet.log"))?;
        if let Err(e) = wait_tcp(&mut proc, port).await {
            let errlog = std::fs::read_dir(dir.join("freenet/log"))?
                .filter_map(|e| std::fs::read_to_string(e.ok()?.path()).ok())
                .collect::<Vec<_>>()
                .join("\n");
            bail!("{e}\nfreenet logs:\n{}", &errlog[errlog.len().saturating_sub(4000)..]);
        }
        Ok(Self { proc, url: format!("ws://127.0.0.1:{port}/v1/contract/command?encodingProtocol=native") })
    }
}

/// Poll until `f` returns Some, or fail after `secs`.
pub async fn eventually<T, F, Fut>(secs: u64, what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        if Instant::now() > deadline {
            panic!("timed out waiting for: {what}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
