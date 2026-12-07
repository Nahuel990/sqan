package keys

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

const (
	wrapKeySpec = types.KeySpecRsa4096
	wrapAlg     = types.EncryptionAlgorithmSpecRsaesOaepSha256
)

type Wrapper struct {
	client *kms.Client
	keyID  string
}

func NewWrapper(c *kms.Client, keyID string) *Wrapper { return &Wrapper{client: c, keyID: keyID} }

// Provision creates the customer key used to wrap per-document keys.
func Provision(ctx context.Context, c *kms.Client) (string, error) {
	out, err := c.CreateKey(ctx, &kms.CreateKeyInput{
		KeySpec:     wrapKeySpec,
		KeyUsage:    types.KeyUsageTypeEncryptDecrypt,
		Description: aws.String("doc-vault document key wrapping"),
	})
	if err != nil {
		return "", err
	}
	return *out.KeyMetadata.KeyId, nil
}

func (w *Wrapper) Wrap(ctx context.Context, dataKey []byte) ([]byte, error) {
	out, err := w.client.Encrypt(ctx, &kms.EncryptInput{
		KeyId:               aws.String(w.keyID),
		Plaintext:           dataKey,
		EncryptionAlgorithm: wrapAlg,
	})
	if err != nil {
		return nil, err
	}
	return out.CiphertextBlob, nil
}
