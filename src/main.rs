use bollard::{
    API_DEFAULT_VERSION, Docker,
    plugin::ContainerCreateBody,
    query_parameters::{
        AttachContainerOptionsBuilder, CreateContainerOptions, StartContainerOptions,
    },
};
use crossterm::terminal;
use futures_util::StreamExt;
use std::{env, io::Write};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    println!("Launching container with agent: {}", agent);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(launch_interactive_container_with_coding_agent())?;

    Ok(())
}

async fn launch_interactive_container_with_coding_agent() -> anyhow::Result<()> {
    let options = CreateContainerOptions {
        name: Some("openteam-agent".to_string()),
        platform: String::new(),
    };

    let docker = Docker::connect_with_unix(
        "/var/folders/5j/299q7gnd7klgzp027l2kyykr0000gn/T/podman/podman-machine-default-api.sock",
        120,
        API_DEFAULT_VERSION,
    )?;
    let container = docker
        .create_container(
            Some(options),
            ContainerCreateBody {
                image: Some("ghcr.io/anomalyco/opencode:latest".to_string()),
                // cmd: Some(vec!["opencode".to_string()]),
                // working_dir: Some("/workspace".to_string()),
                tty: Some(true),
                open_stdin: Some(true),
                attach_stdin: Some(true),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                ..Default::default()
            },
        )
        .await?;

    println!("Container created: {:?}", container);

    println!("Attaching to container...");
    attach_to_container(&docker, &container.id).await?;

    Ok(())
}

async fn attach_to_container(docker: &Docker, container_id: &str) -> anyhow::Result<()> {
    let options = AttachContainerOptionsBuilder::default()
        .stdin(true)
        .stdout(true)
        .stderr(true)
        .stream(true)
        .build();

    // Attach before starting to avoid missing initial output.
    let attached = docker.attach_container(container_id, Some(options)).await?;

    let mut output = attached.output;
    let mut input = attached.input;

    // Enable raw mode on the host terminal.
    anyhow::Context::context(
        terminal::enable_raw_mode(),
        "Failed to enable terminal raw mode",
    )?;

    // Start container.
    if let Err(err) = docker
        .start_container(container_id, None::<StartContainerOptions>)
        .await
    {
        let _ = terminal::disable_raw_mode();
        return Err(err.into());
    }

    // Host keyboard -> container stdin.
    let input_task = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buffer = [0u8; 1024];

        loop {
            match stdin.read(&mut buffer).await {
                Ok(0) => break,
                Ok(n) => {
                    if input.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }

                    if input.flush().await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    // Container output -> host terminal.
    while let Some(result) = output.next().await {
        match result {
            Ok(log) => {
                let bytes = log.into_bytes();

                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&bytes)?;
                stdout.flush()?;
            }
            Err(err) => {
                eprintln!("Container output error: {err}");
                break;
            }
        }
    }

    // Stop forwarding input.
    input_task.abort();

    // Restore host terminal.
    anyhow::Context::context(
        terminal::disable_raw_mode(),
        "Failed to restore terminal mode",
    )?;

    Ok(())
}
