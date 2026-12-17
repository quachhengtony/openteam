use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::http;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};

type ProxyClient = Client<HttpConnector, Incoming>;
type ProxyResponse = Response<BoxBody<Bytes, hyper::Error>>;

async fn proxy(client: ProxyClient, req: Request<Incoming>) -> Result<ProxyResponse, hyper::Error> {
    if Method::CONNECT == req.method() {
        // Case 1: HTTPS traffic (client sends `CONNECT example.com:443 HTTP/1.1`)
        if let Some(addr) = host_addr(req.uri()) {
            tokio::task::spawn(async move {
                match hyper::upgrade::on(req).await {
                    Ok(upgraded) => {
                        if let Err(e) = tunnel(upgraded, addr).await {
                            eprintln!("Tunnel I/O error: {e}");
                        }
                    }
                    Err(e) => eprintln!("Upgrade error: {e}"),
                }
            });
            Ok(Response::new(empty()))
        } else {
            eprintln!("CONNECT host is not socket addr: {:?}", req.uri());
            let mut resp = Response::new(full("CONNECT must be to a socket address"));
            *resp.status_mut() = StatusCode::BAD_REQUEST;
            Ok(resp)
        }
    } else {
        // Case 2: Plain HTTP traffic (client sends `GET http://example.com HTTP/1.1`)
        // The request URI already contains the full scheme and host, so forward it as-is.
        match client.request(req).await {
            Ok(resp) => {
                let (parts, body) = resp.into_parts();
                Ok(Response::from_parts(parts, body.boxed()))
            }
            Err(err) => {
                eprintln!("Forwarding error: {err}");
                let mut resp = Response::new(full("Bad Gateway"));
                *resp.status_mut() = StatusCode::BAD_GATEWAY;
                Ok(resp)
            }
        }
    }
}

fn host_addr(uri: &http::Uri) -> Option<String> {
    uri.authority().map(|auth| auth.to_string())
}

fn empty() -> BoxBody<Bytes, hyper::Error> {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

fn full<T: Into<Bytes>>(chunk: T) -> BoxBody<Bytes, hyper::Error> {
    Full::new(chunk.into())
        .map_err(|never| match never {})
        .boxed()
}

// Copies raw encrypted bytes bidirectionally between client and target server
async fn tunnel(upgraded: Upgraded, addr: String) -> std::io::Result<()> {
    let mut server = TcpStream::connect(addr).await?;
    let mut upgraded = TokioIo::new(upgraded);
    let (_from_client, _from_server) =
        tokio::io::copy_bidirectional(&mut upgraded, &mut server).await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let listener = TcpListener::bind(addr).await?;

    let client: ProxyClient = Client::builder(TokioExecutor::new())
        .http1_title_case_headers(true)
        .http1_preserve_header_case(true)
        .build_http();

    println!("Forward proxy listening on http://{}", addr);

    loop {
        let (stream, _) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let client = client.clone();

        tokio::task::spawn(async move {
            let service = service_fn(move |req| proxy(client.clone(), req));
            // `preserve_header_case` and `title_case_headers` keep legacy servers happy,
            // and `with_upgrades()` is required for HTTPS CONNECT tunneling.
            if let Err(err) = http1::Builder::new()
                .preserve_header_case(true)
                .title_case_headers(true)
                .serve_connection(io, service)
                .with_upgrades()
                .await
            {
                eprintln!("Connection error: {err:?}");
            }
        });
    }
}
