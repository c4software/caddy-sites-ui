//! Reading the log files: the history at startup (rotated .gz files
//! included), then new lines as they come, across rotations

use super::{Logs, MAX_LINE};
use crate::util::sync::Locked;
use flate2::read::GzDecoder;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

/// Calls `f` with each line of a reader until it returns false; a bad byte
/// or an endless line skips that line only, without holding it in memory
pub(super) fn each_line<R: Read>(reader: R, mut f: impl FnMut(&str) -> bool) {
    let mut buf = Vec::new();
    let mut r = BufReader::with_capacity(1 << 16, reader);
    loop {
        buf.clear();
        match (&mut r).take(MAX_LINE as u64).read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) if buf.last() != Some(&b'\n') && buf.len() >= MAX_LINE => {
                // Rest of the line dropped as it is read
                loop {
                    let Ok(chunk) = r.fill_buf() else { return };
                    if chunk.is_empty() {
                        return;
                    }
                    if let Some(i) = chunk.iter().position(|b| *b == b'\n') {
                        r.consume(i + 1);
                        break;
                    }
                    let n = chunk.len();
                    r.consume(n);
                }
            }
            Ok(_) => {
                if !f(String::from_utf8_lossy(&buf).trim_end()) {
                    return;
                }
            }
        }
    }
}

/// A rotated copy of the log `file` (`stem` without `.log`): Caddy's
/// `access-2026-12-07T10-00-00.000.log[.gz]`, or logrotate's `access.log.1[.gz]`
/// and `access.log-20261207[.gz]`
pub(super) fn rotated_name(file: &str, stem: &str, name: &str) -> bool {
    let caddy = name.starts_with(&format!("{stem}-")) && (name.ends_with(".log.gz") || name.ends_with(".log"));
    let logrotate = name.strip_prefix(file).and_then(|r| r.strip_prefix(['.', '-'])).is_some_and(|r| {
        let r = r.strip_suffix(".gz").unwrap_or(r);
        !r.is_empty() && r.chars().all(|c| c.is_ascii_digit())
    });
    caddy || logrotate
}

impl Logs {
    /// Reads what the open file holds past `pos`, in bounded chunks
    pub(super) fn drain(f: &mut File, pos: &mut u64, partial: &mut Vec<u8>, chunk: &mut [u8], live: bool, handle: &mut dyn FnMut(&str, bool)) {
        if f.seek(SeekFrom::Start(*pos)).is_err() {
            return;
        }
        loop {
            let n = match f.read(chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            *pos += n as u64;
            partial.extend_from_slice(&chunk[..n]);
            if let Some(end) = partial.iter().rposition(|b| *b == b'\n') {
                for line in partial[..end].split(|b| *b == b'\n') {
                    if line.len() <= MAX_LINE {
                        handle(String::from_utf8_lossy(line).trim_end(), live);
                    }
                }
                partial.drain(..=end);
            }
            if partial.len() > MAX_LINE {
                partial.clear();
            }
        }
        if partial.capacity() > 4 * MAX_LINE {
            partial.shrink_to(MAX_LINE);
        }
    }

    /// Rotated files of the access log last written after `since`, oldest first
    pub(super) fn rotated(&self, since: SystemTime) -> Vec<std::path::PathBuf> {
        self.rotated_of(&self.cfg.log_file, since)
    }

    /// Rotated files of a log of the log directory last written after `since`, oldest first
    pub(super) fn rotated_of(&self, file: &str, since: SystemTime) -> Vec<std::path::PathBuf> {
        let stem = file.trim_end_matches(".log");
        let mut files: Vec<(SystemTime, std::path::PathBuf)> = std::fs::read_dir(&self.cfg.log_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                let rotated = rotated_name(file, stem, &name);
                let modified = e.metadata().ok()?.modified().ok()?;
                (rotated && modified >= since).then(|| (modified, e.path()))
            })
            .collect();
        files.sort();
        files.into_iter().map(|(_, p)| p).collect()
    }

    /// Lines of a log file, gzipped or not, until `f` returns false
    pub(super) fn read_file(path: &std::path::Path, f: impl FnMut(&str) -> bool) {
        let Ok(file) = File::open(path) else { return };
        if path.extension().is_some_and(|e| e == "gz") {
            each_line(GzDecoder::new(file), f);
        } else {
            each_line(file, f);
        }
    }

    /// Rotated files of the last days, oldest first
    fn backlog(&self, file: &str, handle: &mut dyn FnMut(&str, bool)) {
        let limit = SystemTime::now()
            .checked_sub(Duration::from_secs(self.cfg.backlog_days.saturating_mul(86400)))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        for path in self.rotated_of(file, limit) {
            Self::read_file(&path, |line| {
                handle(line, false);
                true
            });
        }
    }

    /// Reads the history of the access log and of the relayed ports' log
    /// (layer4.log), then follows both, in one thread woken by one watcher;
    /// never returns
    pub fn follow(&self) {
        let started = std::time::Instant::now();
        let mut l4 = super::parser::L4::default();
        let mut access = |line: &str, live: bool| self.handle(line, live);
        let mut ports = |line: &str, live: bool| {
            if let Some(p) = l4.read(line) {
                self.handle_parsed(p, live);
            }
        };
        self.backlog(&self.cfg.log_file, &mut access);
        self.backlog(crate::domain::ports::LOG_FILE, &mut ports);
        let mut tails = [
            Tail::new(self.cfg.log_dir.join(&self.cfg.log_file), &mut access),
            Tail::new(self.cfg.log_dir.join(crate::domain::ports::LOG_FILE), &mut ports),
        ];
        let mut chunk = vec![0u8; 256 << 10];
        // Woken when the log directory changes; read again every few seconds anyway
        // (rotation by another container, a file system without notifications)
        // One pending wake-up is enough: the read that follows takes all that was written
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let watcher = notify::recommended_watcher(move |_| {
            let _ = tx.try_send(());
        })
        .and_then(|mut w| {
            use notify::Watcher;
            w.watch(&self.cfg.log_dir, notify::RecursiveMode::NonRecursive).map(|()| w)
        });
        let wait = match &watcher {
            Ok(_) => Duration::from_secs(5),
            Err(e) => {
                eprintln!("logs: no change notifications ({e}), read every second");
                Duration::from_secs(1)
            }
        };
        // The files as they are now, then the requests kept put back in order
        // of time (two files, read one after the other)
        for t in &mut tails {
            for _ in 0..MAX_ROTATIONS {
                if !t.step(&mut chunk, false) {
                    break;
                }
            }
        }
        super::agg::keep_newest(&mut self.agg.locked().recent);
        self.loading.store(false, Ordering::Relaxed);
        let n = self.agg.locked().ips.len();
        eprintln!("logs: history read in {:.1}s, {n} addresses", started.elapsed().as_secs_f64());
        let mut last_prune = std::time::Instant::now();
        let mut geo_ready = self.geo.ready();
        let mut rounds = 0;
        loop {
            if !geo_ready && self.geo.ready() {
                geo_ready = true;
                self.locate_missing();
            }
            // A file rotated whose new one is there: read again at once (a
            // few times in a row at most)
            let mut again = false;
            for t in &mut tails {
                again |= t.step(&mut chunk, true);
            }
            if again && rounds < MAX_ROTATIONS {
                rounds += 1;
                continue;
            }
            rounds = 0;
            if last_prune.elapsed() > Duration::from_secs(600) {
                self.prune();
                last_prune = std::time::Instant::now();
            }
            // Several changes at once make one read. Without notifications
            // (none set up, or their thread ended): a plain wait
            match rx.recv_timeout(wait) {
                Ok(()) => {
                    std::thread::sleep(Duration::from_millis(100));
                    while rx.try_recv().is_ok() {}
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => std::thread::sleep(Duration::from_secs(1)),
            }
        }
    }
}

/// Rotations followed at once before waiting again
const MAX_ROTATIONS: usize = 8;

/// One log file followed: where it was read up to, across rotations
struct Tail<'a> {
    path: std::path::PathBuf,
    file: Option<File>,
    ino: u64,
    pos: u64,
    partial: Vec<u8>,
    handle: &'a mut dyn FnMut(&str, bool),
}

impl<'a> Tail<'a> {
    fn new(path: std::path::PathBuf, handle: &'a mut dyn FnMut(&str, bool)) -> Tail<'a> {
        Tail { path, file: None, ino: 0, pos: 0, partial: Vec::new(), handle }
    }

    /// Reads what was written since; true when the file rotated and the new
    /// one is there, to be read at once
    fn step(&mut self, chunk: &mut [u8], live: bool) -> bool {
        if self.file.is_none() {
            if let Ok(f) = File::open(&self.path) {
                // Without its inode, a file cannot be told from the next one: not read
                let Ok(m) = f.metadata() else { return false };
                self.ino = m.ino();
                self.pos = 0;
                self.partial.clear();
                self.file = Some(f);
            }
        }
        let Some(f) = self.file.as_mut() else { return false };
        Logs::drain(f, &mut self.pos, &mut self.partial, chunk, live, self.handle);
        // Rotation: the path now names another file (the end of the old
        // one was read above), or the file was truncated
        let rotated = match std::fs::metadata(&self.path) {
            Ok(m) => m.ino() != self.ino || m.len() < self.pos,
            Err(_) => true,
        };
        if !rotated {
            return false;
        }
        // Lines written to the old file just before the rotation
        if let Some(f) = self.file.as_mut() {
            Logs::drain(f, &mut self.pos, &mut self.partial, chunk, live, self.handle);
        }
        self.file = None;
        self.path.exists()
    }
}
