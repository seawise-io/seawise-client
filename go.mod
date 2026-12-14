module github.com/seawise/client

go 1.27.0

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/cenkalti/backoff/v5 v5.0.3 // indirect
	github.com/google/go-containerregistry v0.22.1 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/libp2p/go-buffer-pool v0.0.2 // indirect
	github.com/opencontainers/go-digest v1.0.0 // indirect
	github.com/secure-systems-lab/go-securesystemslib v0.11.1 // indirect
	github.com/sigstore/protobuf-specs v0.5.2 // indirect
	github.com/spf13/pflag v1.0.10 // indirect
	github.com/youmark/pkcs8 v0.0.0-20240726163527-a2c0da244d78 // indirect
	golang.org/x/term v0.48.0 // indirect
	google.golang.org/genproto/googleapis/api v0.0.0-20260727163830-6c54dddc4772 // indirect
)

require (
	github.com/libp2p/go-yamux/v5 v5.1.0
	github.com/seawise-io/seawise-client/tunnelwire v0.0.0
	github.com/sigstore/sigstore v1.11.4
	github.com/spf13/cobra v1.10.2
	github.com/theupdateframework/go-tuf/v2 v2.6.0
	golang.org/x/crypto v0.60.0
	golang.org/x/sys v0.51.0
	google.golang.org/protobuf v1.36.12
)

replace github.com/seawise-io/seawise-client/tunnelwire => ./tunnelwire
