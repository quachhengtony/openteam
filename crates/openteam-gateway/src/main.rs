use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use std::error::Error;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>>{
    let listener = TcpListener::bind("127.0.0.1:8080").await?;

    loop {
        let (mut socket, _) = listener.accept().await?;
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                let n = match socket.readable().await {
                    Ok(_) => match socket.try_read(&mut buf) {
                        Ok(n) if n == 0 => return,
                        Ok(n) => n,
                        Err(_) => return,
                    },
                    Err(_) => return,
                };
                if socket.writable().await.is_err() {
                    return;
                }
                if socket.try_write(&buf[..n]).is_err() {
                    return;
                }
            }
        });
    }
}
