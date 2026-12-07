mod identity;
mod kx;

use ring::rand::SystemRandom;

fn main() {
    let pkcs8 = std::fs::read("/var/lib/mesh-agent/identity.p8").expect("identity");
    let id = identity::Identity::load(&pkcs8);
    let rng = SystemRandom::new();
    let (sk, pk) = kx::ephemeral(&rng);
    let sig = id.sign(&pk);
    let peer_pk = std::fs::read("/run/mesh-agent/peer.pub").expect("peer");
    let key = kx::shared(sk, &peer_pk);
    println!("{} {} {}", id.public().len(), sig.len(), key.len());
}
