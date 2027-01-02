// Wallet-level ML-DSA-87 cross-check against rust-qrllib: the go-qrllib half.
//
// Usage (from inside a go-qrllib checkout, so its go.mod resolves):
//
//	go run wallet_crossverify.go sign <out.json>
//	go run wallet_crossverify.go check <in.json>
//
// Same file format and checks as the Rust example
// crates/qrllib/examples/wallet_crossverify.rs: re-derive the wallet from the
// seed in the other side's file and require the same descriptor, signing
// context, public key and address, then verify the other side's signature at
// the wallet level.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/theQRL/go-qrllib/wallet/common"
	"github.com/theQRL/go-qrllib/wallet/common/descriptor"
	walletml "github.com/theQRL/go-qrllib/wallet/ml_dsa_87"
)

type walletOutput struct {
	Implementation string `json:"implementation"`
	Seed           string `json:"seed"`
	PublicKey      string `json:"publicKey"`
	Descriptor     string `json:"descriptor"`
	SigningContext string `json:"signingContext"`
	Address        string `json:"address"`
	MessageHex     string `json:"messageHex"`
	Signature      string `json:"signature"`
}

// Public test data (the specification's conformance seed). Never fund it.
const (
	testSeedHex = "f29f58aff0b00de2844f7e20bd9eeaacc379150043beeb328335817512b29fbb7184da84a092f842b2a06d72a24a5d28"
	testMessage = "Wallet cross-implementation verification test message"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAILED: "+format+"\n", args...)
	os.Exit(1)
}

func walletFromSeedHex(seedHex string) *walletml.Wallet {
	seed, err := common.HexStrToSeed(seedHex)
	if err != nil {
		fail("seed: %v", err)
	}
	wallet, err := walletml.NewWalletFromSeed(seed)
	if err != nil {
		fail("wallet: %v", err)
	}
	return wallet
}

// describe returns descriptor, signing context, public key and address.
func describe(wallet *walletml.Wallet) (string, string, string, string) {
	pk := wallet.GetPK()
	desc := wallet.GetDescriptor().ToDescriptor()
	return hex.EncodeToString(desc[:]),
		hex.EncodeToString(common.SigningContext(desc)),
		hex.EncodeToString(pk[:]),
		wallet.GetAddressStr()
}

func sign(path string) {
	wallet := walletFromSeedHex(testSeedHex)
	defer wallet.Zeroize()

	message := []byte(testMessage)
	signature, err := wallet.Sign(message)
	if err != nil {
		fail("sign: %v", err)
	}

	desc, context, pk, address := describe(wallet)
	output := walletOutput{
		Implementation: "go-qrllib",
		Seed:           testSeedHex,
		PublicKey:      pk,
		Descriptor:     desc,
		SigningContext: context,
		Address:        address,
		MessageHex:     hex.EncodeToString(message),
		Signature:      hex.EncodeToString(signature[:]),
	}
	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		fail("json: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		fail("write %s: %v", path, err)
	}

	fmt.Printf("go-qrllib wallet output written to %s\n", path)
	fmt.Printf("  Address: %s\n", output.Address)
	fmt.Printf("  PK (first 64 chars): %s...\n", output.PublicKey[:64])
}

func check(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		fail("read %s: %v", path, err)
	}
	var other walletOutput
	if err := json.Unmarshal(data, &other); err != nil {
		fail("parse %s: %v", path, err)
	}

	// Derivation: the same seed must give the same wallet here.
	wallet := walletFromSeedHex(other.Seed)
	defer wallet.Zeroize()
	desc, context, pk, address := describe(wallet)

	fmt.Printf("Checking %s wallet output with go-qrllib...\n", other.Implementation)
	fmt.Printf("  Seed: %s\n", other.Seed)
	fmt.Printf("  %s address: %s\n", other.Implementation, other.Address)
	fmt.Printf("  go-qrllib address: %s\n", address)

	// Hex and the address body are compared case-insensitively: the address
	// string form is not what is under test here.
	var mismatches []string
	for _, field := range []struct{ name, theirs, ours string }{
		{"descriptor", other.Descriptor, desc},
		{"signingContext", other.SigningContext, context},
		{"publicKey", other.PublicKey, pk},
		{"address", other.Address, address},
	} {
		if !strings.EqualFold(field.theirs, field.ours) {
			mismatches = append(mismatches, field.name)
		}
	}
	if len(mismatches) > 0 {
		fail("the same wallet seed derived different values for: %s", strings.Join(mismatches, ", "))
	}
	fmt.Println("  Derivation: same descriptor, signing context, public key and address")

	// Signature: the other side's signature must verify at the wallet level.
	message, err := hex.DecodeString(other.MessageHex)
	if err != nil {
		fail("message: %v", err)
	}
	signature, err := hex.DecodeString(other.Signature)
	if err != nil {
		fail("signature: %v", err)
	}
	pkBytes, err := hex.DecodeString(other.PublicKey)
	if err != nil || len(pkBytes) != walletml.PKSize {
		fail("public key: bad encoding or length")
	}
	descBytes, err := hex.DecodeString(other.Descriptor)
	if err != nil || len(descBytes) != descriptor.DescriptorSize {
		fail("descriptor: bad encoding or length")
	}
	var otherPK walletml.PK
	copy(otherPK[:], pkBytes)
	var otherDesc [descriptor.DescriptorSize]byte
	copy(otherDesc[:], descBytes)
	if !walletml.Verify(message, signature, &otherPK, otherDesc) {
		fail("signature verification failed")
	}
	fmt.Println("  Signature: verified")
}

func main() {
	if len(os.Args) != 3 {
		fail("usage: wallet_crossverify.go sign <out.json> | check <in.json>")
	}
	switch os.Args[1] {
	case "sign":
		sign(os.Args[2])
	case "check":
		check(os.Args[2])
	default:
		fail("usage: wallet_crossverify.go sign <out.json> | check <in.json>")
	}
}
