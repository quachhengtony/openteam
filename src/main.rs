use crossterm::terminal;
use portable_pty::{
    Child, CommandBuilder, MasterPty, PtySize, PtySystem, SlavePty, native_pty_system,
};
use std::{
    env,
    io::{self, Read, Write},
    thread,
};

fn main() -> anyhow::Result<()> {
    let args = env::args().skip(1).collect::<Vec<String>>();
    if args.is_empty() {
        println!("No arguments provided");
        return Ok(());
    }

    let command = &args[0];

    match command.as_str() {
        "new" => handle_new(&args)?,
        _ => println!("Unknown command: {}", command),
    }
    Ok(())
}

fn handle_new(args: &[String]) -> anyhow::Result<()> {
    let separator = args.iter().position(|arg| arg == "--");
    let Some(separator_index) = separator else {
        println!("No separator '--' found");
        return Ok(());
    };

    let agent_args = &args[&separator_index + 1..];
    if agent_args.is_empty() {
        println!("No agent arguments provided after '--'");
        return Ok(());
    }

    let agent = &agent_args[0];

    let pty_system = native_pty_system();

    let pair = pty_system
        .openpty(PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .unwrap();

    let mut cmd = CommandBuilder::new(agent);

    terminal::enable_raw_mode()?;

    let mut child = pair.slave.spawn_command(cmd)?;

    drop(pair.slave);

    let mut writer = pair.master.take_writer()?;

    thread::spawn(move || {
        let mut stdin = io::stdin();
        let mut buffer = [0u8; 4096];

        loop {
            match stdin.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    if writer.write_all(&buffer[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut reader = pair.master.try_clone_reader()?;

    let mut stdout = io::stdout();
    let mut buffer = [0u8; 4096];

    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                stdout.write_all(&buffer[..n])?;
                stdout.flush()?;
            }
            Err(_) => break,
        }
    }

    let status = child.wait()?;

    println!("Child exited with status: {}", status);

    terminal::disable_raw_mode()?;
    Ok(())
}
