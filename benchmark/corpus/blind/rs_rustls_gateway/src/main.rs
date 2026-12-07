mod tls;

fn main() {
    let cfg = tls::server_config();
    println!("alpn: {:?}", cfg.alpn_protocols);
}
