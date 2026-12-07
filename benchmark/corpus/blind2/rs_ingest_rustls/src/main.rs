mod tls;

use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let acceptor = TlsAcceptor::from(tls::server_config("certs/server.crt", "certs/server.key"));
    let listener = TcpListener::bind("0.0.0.0:7443").await?;
    loop {
        let (sock, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            if let Ok(mut stream) = acceptor.accept(sock).await {
                let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
            }
        });
    }
}
