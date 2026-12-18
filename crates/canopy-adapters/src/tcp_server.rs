//! Host TCP server exposing `VirtualElm327` to external 3rd-party tools, Bluetooth bridges,
//! and Android apps, with incremental JSONL logging of every AT command, bus frame, and discrepancy.

use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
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

/// Serve `VirtualElm327` over TCP with incremental append-flushing to trace, discrepancy, and raw AT logs.
pub fn serve_elm327_tcp_with_logs(
    bind_addr: &str,
    elm: &mut VirtualElm327,
    once: bool,
    logs: &SessionLogPaths<'_>,
) -> io::Result<()> {
    // Truncate/initialize log files up front so downstream readers always see valid files.
    for path in [logs.trace_out, logs.discrepancy_out, logs.elm_log_out]
        .into_iter()
        .flatten()
    {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::File::create(path)?;
    }

    let listener = TcpListener::bind(bind_addr)?;
    let local = listener.local_addr()?;
    eprintln!(
        "[canopy-emu] ELM327 TCP listening on {local} (brand={}, model={}, vin={}, ecus={})",
        elm.vehicle.brand.slug(),
        elm.vehicle.model_name,
        elm.vehicle.vin,
        elm.vehicle.ecus.len()
    );

    let mut flushed = FlushedCursors::default();

    for stream in listener.incoming() {
        let stream = stream?;
        if let Err(err) = handle_client(stream, elm, logs, &mut flushed)
            && !matches!(
                err.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            )
        {
            return Err(err);
        }
        flush_incremental(elm, logs, &mut flushed)?;
        if once {
            break;
        }
    }
    Ok(())
}

#[derive(Default)]
struct FlushedCursors {
    traces: usize,
    discrepancies: usize,
    elm: usize,
}

fn handle_client(
    mut stream: TcpStream,
    elm: &mut VirtualElm327,
    logs: &SessionLogPaths<'_>,
    flushed: &mut FlushedCursors,
) -> io::Result<()> {
    let mut byte = [0u8; 1];
    let mut line = Vec::with_capacity(128);
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                let b = byte[0];
                if b == b'\r' || b == b'\n' {
                    if line.is_empty() && b == b'\n' {
                        continue;
                    }
                    let cmd = String::from_utf8_lossy(&line);
                    let resp = elm.handle_line(&cmd);
                    stream.write_all(resp.as_bytes())?;
                    stream.flush()?;
                    flush_incremental(elm, logs, flushed)?;
                    line.clear();
                } else if line.len() < 16384 {
                    line.push(b);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn flush_incremental(
    elm: &VirtualElm327,
    logs: &SessionLogPaths<'_>,
    flushed: &mut FlushedCursors,
) -> io::Result<()> {
    if let Some(p) = logs.trace_out
        && flushed.traces < elm.vehicle.traces.len()
    {
        let mut f = OpenOptions::new().create(true).append(true).open(p)?;
        for t in &elm.vehicle.traces[flushed.traces..] {
            writeln!(f, "{}", format_trace_jsonl(t))?;
        }
        flushed.traces = elm.vehicle.traces.len();
    }
    if let Some(p) = logs.discrepancy_out
        && flushed.discrepancies < elm.vehicle.discrepancies.len()
    {
        let mut f = OpenOptions::new().create(true).append(true).open(p)?;
        for d in &elm.vehicle.discrepancies[flushed.discrepancies..] {
            writeln!(f, "{}", format_discrepancy_jsonl(d))?;
        }
        flushed.discrepancies = elm.vehicle.discrepancies.len();
    }
    if let Some(p) = logs.elm_log_out
        && flushed.elm < elm.elm_log.len()
    {
        let mut f = OpenOptions::new().create(true).append(true).open(p)?;
        for e in &elm.elm_log[flushed.elm..] {
            writeln!(f, "{}", format_elm_exchange_jsonl(e))?;
        }
        flushed.elm = elm.elm_log.len();
    }
    Ok(())
}
