mod body_log;
mod mitm;

use body_log::{LoggingBody, SharedLog, log_line, open_shared_log};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::http;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

type ProxyClient = Client<HttpConnector, BoxBody<Bytes, hyper::Error>>;
type HttpsClient =
    Client<hyper_rustls::HttpsConnector<HttpConnector>, BoxBody<Bytes, hyper::Error>>;
type ProxyResponse = Response<BoxBody<Bytes, hyper::Error>>;

async fn proxy(
    client: ProxyClient,
    https_client: HttpsClient,
    tls_acceptor: TlsAcceptor,
    log: SharedLog,
    req: Request<Incoming>,
) -> Result<ProxyResponse, hyper::Error> {
    log_line(&log, &format!("--> {} {}", req.method(), req.uri()));

    if Method::CONNECT == req.method() {
        // Case 1: HTTPS traffic (client sends `CONNECT example.com:443 HTTP/1.1`).
        // Terminate TLS ourselves (using a cert minted on the fly by our MITM CA) so we
        // can decrypt, log, and re-encrypt the forwarded request/response.
        if let Some(addr) = host_addr(req.uri()) {
            let tunnel_log = log.clone();
            tokio::task::spawn(async move {
                let upgraded = match hyper::upgrade::on(req).await {
                    Ok(upgraded) => upgraded,
                    Err(e) => {
                        eprintln!("Upgrade error: {e}");
                        return;
                    }
                };

                let tls_stream = match tls_acceptor.accept(TokioIo::new(upgraded)).await {
                    Ok(stream) => stream,
                    Err(e) => {
                        log_line(&tunnel_log, &format!("<-- TLS handshake error: {e}"));
                        eprintln!("TLS handshake error: {e}");
                        return;
                    }
                };

                let service_log = tunnel_log.clone();
                let service = service_fn(move |req| {
                    handle_mitm_request(
                        https_client.clone(),
                        addr.clone(),
                        service_log.clone(),
                        req,
                    )
                });
                let result = http1::Builder::new()
                    .preserve_header_case(true)
                    .title_case_headers(true)
                    .serve_connection(TokioIo::new(tls_stream), service)
                    .await;

                match result {
                    Ok(()) => log_line(&tunnel_log, "<-- tunnel closed"),
                    Err(e) => log_line(&tunnel_log, &format!("<-- tunnel error: {e}")),
                }
            });
            log_line(&log, "<-- 200 Connection Established");
            Ok(Response::new(empty()))
        } else {
            eprintln!("CONNECT host is not socket addr: {:?}", req.uri());
            log_line(&log, "<-- 400 Bad Request");
            let mut resp = Response::new(full("CONNECT must be to a socket address"));
            *resp.status_mut() = StatusCode::BAD_REQUEST;
            Ok(resp)
        }
    } else {
        // Case 2: Plain HTTP traffic (client sends `GET http://example.com HTTP/1.1`)
        // The request URI already contains the full scheme and host, so forward it as-is.
        let (parts, body) = req.into_parts();
        let body = LoggingBody::new(body, log.clone()).boxed();
        let req = Request::from_parts(parts, body);

        match client.request(req).await {
            Ok(resp) => {
                log_line(&log, &format!("<-- {}", resp.status()));
                let (parts, body) = resp.into_parts();
                let body = LoggingBody::new(body, log.clone()).boxed();
                Ok(Response::from_parts(parts, body))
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

// Handles one decrypted HTTP request from inside a MITM'd TLS tunnel, forwarding it
// upstream over a fresh TLS connection and streaming both the request and response
// bodies through the shared log as they pass through.
async fn handle_mitm_request(
    client: HttpsClient,
    addr: String,
    log: SharedLog,
    req: Request<Incoming>,
) -> Result<ProxyResponse, hyper::Error> {
    log_line(
        &log,
        &format!("--> [TLS] {} https://{}{}", req.method(), addr, req.uri()),
    );

    let (mut parts, body) = req.into_parts();
    let body = LoggingBody::new(body, log.clone()).boxed();

    parts.uri = match build_forward_uri(&addr, &parts.uri) {
        Ok(uri) => uri,
        Err(e) => {
            eprintln!("Failed to build forward URI: {e}");
            let mut resp = Response::new(full("Bad Gateway"));
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            return Ok(resp);
        }
    };
    let req = Request::from_parts(parts, body);

    match client.request(req).await {
        Ok(resp) => {
            log_line(&log, &format!("<-- [TLS] {}", resp.status()));
            let (parts, body) = resp.into_parts();
            let body = LoggingBody::new(body, log.clone()).boxed();
            Ok(Response::from_parts(parts, body))
        }
        Err(err) => {
            eprintln!("Forwarding error: {err}");
            let mut resp = Response::new(full("Bad Gateway"));
            *resp.status_mut() = StatusCode::BAD_GATEWAY;
            Ok(resp)
        }
    }
}

// Rebuilds the origin-form request URI (e.g. `/path?query`) into an absolute
// `https://host:port/path?query` URI pointing at the original CONNECT target.
fn build_forward_uri(addr: &str, uri: &http::Uri) -> Result<http::Uri, http::Error> {
    let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    http::Uri::builder()
        .scheme("https")
        .authority(addr)
        .path_and_query(path_and_query)
        .build()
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| "failed to install rustls crypto provider")?;

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
    let listener = TcpListener::bind(addr).await?;

    let http_client: ProxyClient = Client::builder(TokioExecutor::new())
        .http1_title_case_headers(true)
        .http1_preserve_header_case(true)
        .build_http();

    let https_connector = HttpsConnectorBuilder::new()
        .with_native_roots()?
        .https_only()
        .enable_http1()
        .build();
    let https_client: HttpsClient = Client::builder(TokioExecutor::new())
        .http1_title_case_headers(true)
        .http1_preserve_header_case(true)
        .build(https_connector);

    let (ca_cert, ca_key) = mitm::load_or_create_ca(Path::new("ca"))?;
    let resolver = Arc::new(mitm::MitmCertResolver::new(ca_cert, ca_key));
    let server_config = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    );
    let tls_acceptor = TlsAcceptor::from(server_config);

    let log = open_shared_log("proxy.log")?;

    println!("Forward proxy listening on http://{}", addr);

    loop {
        let (stream, _) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let http_client = http_client.clone();
        let https_client = https_client.clone();
        let tls_acceptor = tls_acceptor.clone();
        let log = log.clone();

        tokio::task::spawn(async move {
            let service = service_fn(move |req| {
                proxy(
                    http_client.clone(),
                    https_client.clone(),
                    tls_acceptor.clone(),
                    log.clone(),
                    req,
                )
            });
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
