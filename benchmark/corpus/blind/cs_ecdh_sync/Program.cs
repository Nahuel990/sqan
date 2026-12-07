using System;
using SyncClient;

var peer = Convert.FromBase64String(Environment.GetEnvironmentVariable("SYNC_PEER_KEY") ?? "");
var (pub, key) = KeyExchange.Derive(peer);
Console.WriteLine(Convert.ToBase64String(pub));
Console.WriteLine($"session key bytes: {key.Length}");
