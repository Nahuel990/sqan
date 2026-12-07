package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"os"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/example/doc-vault/internal/keys"
)

func main() {
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		log.Fatal(err)
	}
	client := kms.NewFromConfig(cfg)
	if len(os.Args) > 1 && os.Args[1] == "provision" {
		id, err := keys.Provision(ctx, client)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(id)
		return
	}
	dk := make([]byte, 32)
	rand.Read(dk)
	wrapped, err := keys.NewWrapper(client, os.Getenv("VAULT_KMS_KEY")).Wrap(ctx, dk)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%x\n", wrapped)
}
