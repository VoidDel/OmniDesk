//! Interactive shells of the logged-in user.
//!
//! The agent starts this executable again as the user (`--user-shell`). That process owns the
//! pseudo console, so neither the shell nor its console host ever runs as SYSTEM.

use super::process::{TokenProcess, agent_user_token};
use omnidesk_ssh::pty_service::{ShellControl, SpawnedShell, spawn_local_shell};
use std::io::{self, Read, Write};
use std::time::Duration;

const FRAME_INPUT: u8 = 0;
const FRAME_RESIZE: u8 = 1;
const MAX_FRAME: usize = 16 * 1024 * 1024;

fn write_frame(out: &mut impl Write, kind: u8, data: &[u8]) -> io::Result<()> {
    let len = u32::try_from(data.len()).map_err(io::Error::other)?;
    out.write_all(&[kind])?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(data)?;
    out.flush()
}

fn read_frame(input: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    input.read_exact(&mut head)?;
    let len = u32::from_le_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::other("oversized frame"));
    }
    let mut data = vec![0u8; len];
    input.read_exact(&mut data)?;
    Ok((head[0], data))
}

/// The agent's side of a shell in a `--user-shell` process.
struct UserShell(TokenProcess);

impl UserShell {
    fn send(&mut self, kind: u8, data: &[u8]) -> io::Result<()> {
        let stdin = self.0.stdin.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        data.chunks(MAX_FRAME)
            .try_for_each(|part| write_frame(stdin, kind, part))
    }
}

impl ShellControl for UserShell {
    fn write_input(&mut self, data: &[u8]) -> io::Result<()> {
        self.send(FRAME_INPUT, data)
    }

    fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        let [a, b] = cols.to_le_bytes();
        let [c, d] = rows.to_le_bytes();
        self.send(FRAME_RESIZE, &[a, b, c, d])
    }

    fn is_running(&mut self) -> bool {
        self.0.is_running()
    }

    fn kill(&mut self) {
        self.0.stop(Duration::from_millis(300));
    }
}

impl Drop for UserShell {
    fn drop(&mut self) {
        self.kill();
    }
}

/// `omnidesk_ssh` shell spawner of the agent.
pub fn spawn_as_user(cols: u16, rows: u16, program: Option<&str>) -> Result<SpawnedShell, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let (cols, rows) = (cols.to_string(), rows.to_string());
    let mut args = vec![super::ARG_USER_SHELL, &cols, &rows];
    args.extend(program);
    let mut process = TokenProcess::spawn(&agent_user_token()?, &exe, &args)?;
    Ok(SpawnedShell {
        name: program.unwrap_or("powershell.exe").to_owned(),
        output: Box::new(process.stdout.take().ok_or("no shell output")?),
        control: Box::new(UserShell(process)),
    })
}

/// `--user-shell <cols> <rows> [program]`: runs a shell in a pseudo console, takes frames on
/// standard input and writes the raw terminal output to standard output.
pub fn run_host(args: &[String]) -> Result<(), String> {
    let number = |i: usize| args.get(i).and_then(|v| v.parse::<u16>().ok());
    let (Some(cols), Some(rows)) = (number(0), number(1)) else {
        return Err("expected columns and rows".to_owned());
    };
    let SpawnedShell {
        mut output,
        mut control,
        ..
    } = spawn_local_shell(cols, rows, args.get(2).map(String::as_str), &[])?;
    std::thread::spawn(move || {
        let mut stdout = io::stdout().lock();
        let mut buf = [0u8; 8192];
        while let Ok(n @ 1..) = output.read(&mut buf) {
            if stdout
                .write_all(&buf[..n])
                .and_then(|()| stdout.flush())
                .is_err()
            {
                break;
            }
        }
    });
    let (frames_tx, frames) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock();
        while let Ok(frame) = read_frame(&mut stdin) {
            if frames_tx.send(frame).is_err() {
                break;
            }
        }
    });
    loop {
        use std::sync::mpsc::RecvTimeoutError;
        match frames.recv_timeout(Duration::from_millis(200)) {
            Ok((FRAME_INPUT, data)) => {
                let _ = control.write_input(&data);
            }
            Ok((FRAME_RESIZE, data)) => {
                if let Ok([a, b, c, d]) = <[u8; 4]>::try_from(data.as_slice()) {
                    let _ = control.resize(u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d]));
                }
            }
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => {
                if !control.is_running() {
                    // Let the last output through; the console keeps its pipe open.
                    std::thread::sleep(Duration::from_millis(150));
                    return Ok(());
                }
            }
            // The agent closed the shell or is gone.
            Err(RecvTimeoutError::Disconnected) => {
                control.kill();
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, FRAME_INPUT, b"dir\r").unwrap();
        write_frame(&mut buf, FRAME_RESIZE, &[80, 0, 24, 0]).unwrap();
        let mut input = buf.as_slice();
        assert_eq!(read_frame(&mut input).unwrap(), (0, b"dir\r".to_vec()));
        assert_eq!(read_frame(&mut input).unwrap(), (1, vec![80, 0, 24, 0]));
        assert!(read_frame(&mut input).is_err());
        assert!(read_frame(&mut [0, 255, 255, 255, 255].as_slice()).is_err());
    }
}
