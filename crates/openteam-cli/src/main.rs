use bollard::{
    API_DEFAULT_VERSION, Docker, body_full,
    plugin::ContainerCreateBody,
    query_parameters::{
        AttachContainerOptionsBuilder, CreateContainerOptions, ResizeContainerTTYOptionsBuilder,
        StartContainerOptions, UploadToContainerOptionsBuilder,
    },
};
use crossterm::terminal;
use futures_util::StreamExt;
use std::{env, io::Write};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// Where the MITM CA cert gets placed inside the container; referenced by the CA-aware env vars.
const CA_CERT_CONTAINER_PATH: &str = "/usr/local/share/ca-certificates/openteam-mitm-ca.pem";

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
    // `host.containers.internal` is Podman's host-gateway DNS alias, resolving to the
    // host machine from inside the container so traffic reaches the openteam-gateway proxy.
    let gateway_proxy = "http://host.containers.internal:8080";
    let container = docker
        .create_container(
            Some(options),
            ContainerCreateBody {
                image: Some("ghcr.io/anomalyco/opencode:latest".to_string()),
                // cmd: Some(vec!["opencode".to_string()]),
                // working_dir: Some("/workspace".to_string()),
                env: Some(vec![
                    format!("HTTP_PROXY={gateway_proxy}"),
                    format!("HTTPS_PROXY={gateway_proxy}"),
                    format!("http_proxy={gateway_proxy}"),
                    format!("https_proxy={gateway_proxy}"),
                    // Tools that don't use the OS trust store need the CA path spelled out directly.
                    format!("NODE_EXTRA_CA_CERTS={CA_CERT_CONTAINER_PATH}"),
                    format!("SSL_CERT_FILE={CA_CERT_CONTAINER_PATH}"),
                    format!("REQUESTS_CA_BUNDLE={CA_CERT_CONTAINER_PATH}"),
                    format!("CURL_CA_BUNDLE={CA_CERT_CONTAINER_PATH}"),
                    format!("GIT_SSL_CAINFO={CA_CERT_CONTAINER_PATH}"),
                ]),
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

    install_gateway_ca_cert(&docker, &container.id).await?;

    println!("Attaching to container...");
    attach_to_container(&docker, &container.id).await?;

    Ok(())
}

// Uploads the openteam-gateway's MITM CA cert into the container's trust store directory
// (before the container is started) so TLS traffic through the proxy is trusted.
async fn install_gateway_ca_cert(docker: &Docker, container_id: &str) -> anyhow::Result<()> {
    let ca_cert_path = env::var("OPENTEAM_GATEWAY_CA_CERT")
        .unwrap_or_else(|_| "../openteam-gateway/ca/ca-cert.pem".to_string());
    let ca_cert_bytes = std::fs::read(&ca_cert_path)
        .map_err(|e| anyhow::anyhow!("Failed to read gateway CA cert at {ca_cert_path}: {e}"))?;

    let mut tar_builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(ca_cert_bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar_builder.append_data(
        &mut header,
        "openteam-mitm-ca.pem",
        ca_cert_bytes.as_slice(),
    )?;
    let tar_bytes = tar_builder.into_inner()?;

    let options = UploadToContainerOptionsBuilder::default()
        .path("/usr/local/share/ca-certificates")
        .build();
    docker
        .upload_to_container(container_id, Some(options), body_full(tar_bytes.into()))
        .await?;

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

    resize_container_tty(docker, container_id).await;
    let resize_task = spawn_resize_on_terminal_change(docker.clone(), container_id.to_string());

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
    resize_task.abort();

    // Restore host terminal.
    anyhow::Context::context(
        terminal::disable_raw_mode(),
        "Failed to restore terminal mode",
    )?;

    Ok(())
}

async fn resize_container_tty(docker: &Docker, container_id: &str) {
    if let Ok((cols, rows)) = terminal::size() {
        let options = ResizeContainerTTYOptionsBuilder::default()
            .h(rows as i32)
            .w(cols as i32)
            .build();

        let _ = docker.resize_container_tty(container_id, options).await;
    }
}

fn spawn_resize_on_terminal_change(
    docker: Docker,
    container_id: String,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(mut sigwinch) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
        else {
            return;
        };
        while sigwinch.recv().await.is_some() {
            resize_container_tty(&docker, &container_id).await;
        }
    })
}
