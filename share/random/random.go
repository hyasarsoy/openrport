package random

import (
	"crypto/rand"
	"math/big"

	"github.com/google/uuid"
)

const (
	alpha    = "abcdefghijklmnopqrstuvwxyz"
	num      = "0123456789"
	alphaNum = alpha + num
	hex      = num + "abcdef"
)

// AlphaNum returns a random string of length 'n' using alphanumeric characters, regexp: [a-z0-9]{n}.
var AlphaNum = func(n int) string {
	return String(n, alphaNum)
}

// Hex returns a random hex of length 'n', regexp: [a-f0-9]{n}.
func Hex(n int) string {
	return String(n, hex)
}

// Code returns a random string of length 'n' using only numbers, regexp: [0-9]{n}.
func Code(n int) string {
	return String(n, num)
}

// String returns a random string of length 'n' using character set 'chars'.
// It draws from the operating system's cryptographically secure generator.
func String(n int, chars string) string {
	res := make([]byte, n)
	max := big.NewInt(int64(len(chars)))
	for i := range res {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			// crypto/rand never fails on supported platforms; refuse to continue with weak randomness
			panic("random: failed to read from crypto/rand: " + err.Error())
		}
		res[i] = chars[idx.Int64()]
	}
	return string(res)
}

// UUID4 returns a random generated UUID4.
var UUID4 = func() (string, error) {
	uuid, err := uuid.NewRandom()
	if err != nil {
		return "", err
	}
	return uuid.String(), nil
}
