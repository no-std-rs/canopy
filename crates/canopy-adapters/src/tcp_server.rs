//! Host TCP server exposing `VirtualElm327` to external 3rd-party tools, Bluetooth bridges,
//! and Android apps, with buffered JSONL logging of every AT command, bus frame, and discrepancy.

use std::{
    fs::{File, OpenOptions},
    io::{self, BufWriter, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
};

use crate::{
    discrepancy::{format_discrepancy_jsonl, format_elm_exchange_jsonl, format_trace_jsonl},
    elm327::VirtualElm327,
};

/// Log file destinations for a live emulator session.
#[derive(Debug, Default, Clone)]
pub struct SessionLogPaths<'a> {
    pub trace_out: Option<&'a Path>,
    pub discrepancy_out: Option<&'a Path>,
    pub elm_log_out: Option<&'a Path>,
}

/// Serve a `VirtualElm327` instance over TCP (e.g. `127.0.0.1:35000`), compatible with
/// Wi-Fi ELM327 clients, Bluetooth SPP/BLE bridges, `python-OBD`, and `udsoncan`.
pub fn serve_elm327_tcp(
    bind_addr: &str,
    elm: &mut VirtualElm327,
    once: bool,
    trace_out: Option<&Path>,
    discrepancy_out: Option<&Path>,
) -> io::Result<()> {
    serve_elm327_tcp_with_logs(
        bind_addr,
        elm,
        once,
        &SessionLogPaths {
            trace_out,
            discrepancy_out,
            elm_log_out: None,
        },
    )
}

/// Serve `VirtualElm327` over TCP with persistent buffered JSONL writers for traces,
/// discrepancies, and raw AT exchanges.
pub fn serve_elm327_tcp_with_logs(
    bind_addr: &str,
    elm: &mut VirtualElm327,
    once: bool,
    logs: &SessionLogPaths<'_>,
) -> io::Result<()> {
    let mut writers = LogWriters::create(logs)?;
    let listener = TcpListener::bind(bind_addr)?;
    let local = listener.local_addr()?;
    eprintln!(
        "[canopy-emu] ELM327 TCP listening on {local} (brand={}, model={}, vin={}, ecus={})",
        elm.vehicle.brand.slug(),
        elm.vehicle.model_name,
        elm.vehicle.vin,
        elm.vehicle.ecus.len()
    );

    for stream in listener.incoming() {
        let stream = stream?;
        let _ = stream.set_nodelay(true);
        if let Err(err) = handle_client(stream, elm, &mut writers)
            && !matches!(
                err.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            )
        {
            return Err(err);
        }
        writers.flush_all(elm)?;
        if once {
            break;
        }
    }
    Ok(())
}

struct LogWriters {
    trace: Option<BufWriter<File>>,
    discrepancy: Option<BufWriter<File>>,
    elm: Option<BufWriter<File>>,
    flushed_traces: usize,
    flushed_discrepancies: usize,
    flushed_elm: usize,
}

impl LogWriters {
    fn open_file(path: Option<&Path>) -> io::Result<Option<BufWriter<File>>> {
        let Some(p) = path else { return Ok(None) };
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(p)?;
        Ok(Some(BufWriter::with_capacity(16 * 1024, file)))
    }

    fn create(logs: &SessionLogPaths<'_>) -> io::Result<Self> {
        Ok(Self {
            trace: Self::open_file(logs.trace_out)?,
            discrepancy: Self::open_file(logs.discrepancy_out)?,
            elm: Self::open_file(logs.elm_log_out)?,
            flushed_traces: 0,
            flushed_discrepancies: 0,
            flushed_elm: 0,
        })
    }

    fn write_pending(&mut self, elm: &VirtualElm327) -> io::Result<()> {
        if let Some(w) = &mut self.trace
            && self.flushed_traces < elm.vehicle.traces.len()
        {
            for t in &elm.vehicle.traces[self.flushed_traces..] {
                writeln!(w, "{}", format_trace_jsonl(t))?;
            }
            self.flushed_traces = elm.vehicle.traces.len();
        }
        if let Some(w) = &mut self.discrepancy
            && self.flushed_discrepancies < elm.vehicle.discrepancies.len()
        {
            for d in &elm.vehicle.discrepancies[self.flushed_discrepancies..] {
                writeln!(w, "{}", format_discrepancy_jsonl(d))?;
            }
            self.flushed_discrepancies = elm.vehicle.discrepancies.len();
        }
        if let Some(w) = &mut self.elm
            && self.flushed_elm < elm.elm_log.len()
        {
            for e in &elm.elm_log[self.flushed_elm..] {
                writeln!(w, "{}", format_elm_exchange_jsonl(e))?;
            }
            self.flushed_elm = elm.elm_log.len();
        }
        Ok(())
    }

    fn flush_all(&mut self, elm: &VirtualElm327) -> io::Result<()> {
        self.write_pending(elm)?;
        if let Some(w) = &mut self.trace {
            w.flush()?;
        }
        if let Some(w) = &mut self.discrepancy {
            w.flush()?;
        }
        if let Some(w) = &mut self.elm {
            w.flush()?;
        }
        Ok(())
    }
}

fn handle_client(
    mut stream: TcpStream,
    elm: &mut VirtualElm327,
    writers: &mut LogWriters,
) -> io::Result<()> {
    let mut chunk = [0u8; 4096];
    let mut line = Vec::with_capacity(128);
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                for &b in &chunk[..n] {
                    if b == b'\r' || b == b'\n' {
                        if line.is_empty() && b == b'\n' {
                            continue;
                        }
                        let cmd = String::from_utf8_lossy(&line);
                        let resp = elm.handle_line(&cmd);
                        stream.write_all(resp.as_bytes())?;
                        writers.write_pending(elm)?;
                        line.clear();
                    } else if line.len() < 16384 {
                        line.push(b);
                    }
                }
                stream.flush()?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
