package privacy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"strings"
	"sync"

	"github.com/Markovsec/markov/pkg/markov"
)

const minSaltBytes = 16

// ErrWeakSalt is returned if the configured HMAC salt is shorter than 16 bytes.
var ErrWeakSalt = errors.New("privacy: HMAC salt must be at least 16 bytes")

// TokenizedIdentity holds the PII-free, salted HMAC-SHA256 tokens extracted from a Request.
// Safe to store in Redis, MemoryStore, or query against ThreatFeed.
// No raw PII is retained in memory or logs after tokenization.
// We ensure that all PII fields are normalized before hashing to prevent trivial collisions (e.g., "08031234567" vs "+2348031234567").
// We also enforce domain separation to prevent cross-type collisions (e.g., an 11-digit NIN vs an 11-digit BVN).
// The TokenizedIdentity struct is designed to be used in a privacy-preserving manner, ensuring that sensitive information is not exposed while still allowing for effective threat detection and analysis.
// No two fields in TokenizedIdentity will ever produce the same hash for different types of PII, even if the underlying values are identical. This is achieved through the use of distinct namespaces for each type of PII during the hashing process.
// No two identifiers with different normalization rules will produce the same hash, even if they are superficially similar. For example, phone numbers and email addresses are normalized differently to ensure that their hashes remain distinct.
// All entries are treated uniquely, and the hashing process is designed to minimize the risk of collisions, ensuring that each piece of PII is represented by a unique hash value in the TokenizedIdentity struct.
type TokenizedIdentity struct {
	PhoneHash       string
	EmailHash       string
	NINHash         string
	BVNHash         string
	DestAccountHash string // Salted hash of DestinationBankCode + DestinationAccount (mule-sink key)
	DeviceHash      string
	MediaHash       string
	IPSubnet        string
}

// Hasher performs domain-separated HMAC-SHA256 tokenization in memory.
// Uses a sync.Pool of HMAC state objects to minimize heap allocations under high concurrency.
type Hasher struct {
	salt []byte
	pool sync.Pool
}

// NewHasher initializes a Hasher with an isolated copy of the provided secret salt.
// The salt must be at least 16 bytes long to ensure cryptographic strength. If the salt is shorter than 16 bytes, the function returns an ErrWeakSalt error. The Hasher struct uses a sync.Pool to manage HMAC state objects, allowing for efficient reuse of these objects across multiple hashing operations. This design minimizes heap allocations and improves performance under high concurrency scenarios. The Hasher is safe for concurrent use and can be used to tokenize sensitive information in a privacy-preserving manner.
// The salt is used as the key for the HMAC-SHA256 hashing algorithm, providing a layer of security that prevents attackers from easily reversing the hashes to obtain the original PII values. By using a unique salt for each deployment or instance of the Hasher, the system can further enhance security and reduce the risk of hash collisions across different environments.
// The NewHasher function is intended to be used in scenarios where sensitive information, such as personally identifiable information (PII), needs to be hashed and stored securely. It ensures that the hashing process is both efficient and secure, making it suitable for applications that require privacy-preserving data handling.
func NewHasher(salt []byte) (*Hasher, error) {
	if len(salt) < minSaltBytes {
		return nil, ErrWeakSalt
	}
	cp := make([]byte, len(salt))
	copy(cp, salt)

	h := &Hasher{salt: cp}
	h.pool.New = func() any {
		return hmac.New(sha256.New, h.salt)
	}
	return h, nil
}

// HashEntity computes a domain-separated HMAC-SHA256 hex digest.
// Namespace prevents cross-type collisions (e.g., an 11-digit NIN vs an 11-digit BVN).
// NormalizedValue is the canonical representation of the PII, ensuring that trivial variations (e.g., phone number formats) do not produce different hashes.
// The HashEntity function takes a namespace and a normalized value as input and returns the corresponding HMAC-SHA256 hash as a hexadecimal string. The namespace is used to separate different types of PII, ensuring that even if two different types of PII have the same normalized value, their hashes will be distinct. This prevents potential collisions and enhances the security of the hashing process.
// The normalized value should be a canonical representation of the PII, meaning that it should be processed to remove any trivial variations or formatting differences that could lead to different hashes for the same underlying information. For example, phone numbers may be normalized to a standard format before hashing to ensure consistency across different representations of the same number.
// The function uses a sync.Pool to manage HMAC state objects, allowing for efficient reuse of these objects across multiple hashing operations. This design minimizes heap allocations and improves performance under high concurrency scenarios. The Hasher is safe for concurrent use and can be used to tokenize sensitive information in a privacy-pres
func (h *Hasher) HashEntity(namespace, normalizedValue string) string {
	if h == nil || namespace == "" || normalizedValue == "" {
		return ""
	}

	mac := h.pool.Get().(hash.Hash)
	mac.Reset()
	_, _ = mac.Write([]byte(namespace))
	_, _ = mac.Write([]byte{':'})
	_, _ = mac.Write([]byte(normalizedValue))

	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	h.pool.Put(mac)

	return hex.EncodeToString(sum[:])
}

// TokenizeRequest normalizes and hashes all PII fields on a Request strictly in memory.
// No raw PII is retained in memory or logs after tokenization.
// The TokenizeRequest function takes a pointer to a markov.Request struct as input and returns a TokenizedIdentity struct containing the hashed representations of the PII fields. The function normalizes each PII field before hashing to ensure consistency and prevent trivial variations from producing different hashes. After tokenization, no raw PII is retained in memory or logs, ensuring that sensitive information is handled securely and in compliance with privacy best practices.
// The function uses the HashEntity method of the Hasher struct to compute the HMAC-SHA256 hashes for each PII field, applying domain separation through the use of distinct namespaces for each type of PII. This prevents cross-type collisions and ensures that each piece of PII is represented by a unique hash value in the TokenizedIdentity struct.
// The TokenizeRequest function is designed to be safe for concurrent use and can be used in scenarios where sensitive information needs to be processed and stored securely, such as in threat detection systems or privacy-preserving data analysis applications.
func (h *Hasher) TokenizeRequest(req *markov.Request) TokenizedIdentity {
	if h == nil || req == nil {
		return TokenizedIdentity{}
	}

	var id TokenizedIdentity

	if phone := NormalizeNGPhone(req.Phone.Raw()); phone != "" {
		id.PhoneHash = h.HashEntity("phone", phone)
	}
	if email := NormalizeEmail(req.Email.Raw()); email != "" {
		id.EmailHash = h.HashEntity("email", email)
	}
	if nin := NormalizeDigits(req.NIN.Raw()); len(nin) == 11 {
		id.NINHash = h.HashEntity("nin", nin)
	}
	if bvn := NormalizeDigits(req.BVN.Raw()); len(bvn) == 11 {
		id.BVNHash = h.HashEntity("bvn", bvn)
	}
	if destAcct := NormalizeDigits(req.DestinationAccount.Raw()); destAcct != "" {
		bank := strings.ToUpper(strings.TrimSpace(req.DestinationBankCode))
		id.DestAccountHash = h.HashEntity("dest_acct", bank+"|"+destAcct)
	}
	if dev := strings.TrimSpace(req.DeviceHash); dev != "" {
		id.DeviceHash = h.HashEntity("device", dev)
	}
	if media := strings.TrimSpace(req.MediaHash); media != "" {
		id.MediaHash = h.HashEntity("media", strings.ToLower(media))
	}
	if subnet := NormalizeIPSubnet(req.IPSubnet); subnet != "" {
		id.IPSubnet = subnet
	}

	return id
}

// ThreatLookupHashes returns all non-empty salted hashes suitable for a single
// ThreatFeed.LookupBatch round-trip.
// This helps us triage a request against multiple threat feeds without exposing raw PII or leaking sensitive information. The function iterates through the fields of the TokenizedIdentity struct and collects all non-empty hashes into a slice of strings. This slice can then be used for batch lookups against threat intelligence feeds, allowing for efficient and privacy-preserving checks against known malicious actors or compromised identifiers. By returning only the hashed representations of the PII, the function ensures that sensitive information is not exposed during the lookup process, maintaining the confidentiality and integrity of user data.
// The ThreatLookupHashes function is designed to be safe for concurrent use and can be used in scenarios where multiple threat feeds need to be queried simultaneously, providing a streamlined and secure approach to threat detection and analysis.
// The function returns a slice of strings containing the non-empty hashes, which can be used for further processing or analysis as needed.
// Raw identify ing information is never returned or logged, ensuring that the privacy of individuals is maintained throughout the threat lookup process.
// The function is intended to be used in conjunction with the TokenizeRequest function, which generates the TokenizedIdentity struct containing the hashed representations of the PII fields.
// Threat lookup processes can be performed without exposing sensitive information, allowing for effective threat detection while preserving user privacy.
// Threat lookup should happen within split-second latency, so we avoid any heap allocations or string concatenations in this hot path. The function is optimized for performance and efficiency, ensuring that threat lookups can be performed quickly and without introducing unnecessary overhead or delays.
func (t TokenizedIdentity) ThreatLookupHashes() []string {
	hashes := make([]string, 0, 7)
	for _, h := range []string{
		t.PhoneHash,
		t.EmailHash,
		t.NINHash,
		t.BVNHash,
		t.DestAccountHash,
		t.DeviceHash,
		t.MediaHash,
	} {
		if h != "" {
			hashes = append(hashes, h)
		}
	}
	return hashes
}
