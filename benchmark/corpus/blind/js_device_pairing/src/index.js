const pairing = require('./pairing');

const identity = pairing.deviceIdentity();
const { ecdh, pub } = pairing.startPairing();

process.stdout.write(JSON.stringify({ pub }) + '\n');
process.stdin.once('data', (line) => {
  const msg = JSON.parse(line.toString());
  const key = pairing.finishPairing(ecdh, msg.peer);
  const proof = pairing.signChallenge(identity.privateKey, msg.challenge);
  process.stdout.write(JSON.stringify({ proof: proof.toString('base64'), kid: key.subarray(0, 4).toString('hex') }) + '\n');
});
