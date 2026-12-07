package gatewaycfg

// Paths the gateway sidecar mounts; verification happens in the sidecar, not here.
const (
	JWTPublicKeyPath = "keys/jwt_pub.pem"
	Audience         = "internal-api"
)
