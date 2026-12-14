package appstore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math"
	"time"
)

const (
	maxCertificateBytes       = 16 * 1024
	maxCertificateBase64Bytes = ((maxCertificateBytes + 2) / 3) * 4
)

var (
	oidAppleLeafMarker         = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	oidAppleIntermediateMarker = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
	oidBasicConstraints        = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidKeyUsage                = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtKeyUsage             = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidCodeSigning             = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	oidECPublicKey             = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidNamedCurveP256          = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
)

type pinnedRoot struct {
	der           []byte
	cert          *x509.Certificate
	pool          *x509.CertPool
	notBeforeUnix int64
	notAfterUnix  int64
}

func newPinnedRoot(der []byte) (pinnedRoot, error) {
	if len(der) == 0 || len(der) > maxCertificateBytes {
		return pinnedRoot{}, ErrInvalidTrustAnchors
	}
	cert, err := parseSingleV3Cert(der)
	if err != nil {
		return pinnedRoot{}, ErrInvalidTrustAnchors
	}
	if countExtension(cert, oidBasicConstraints) > 1 || !cert.BasicConstraintsValid || !cert.IsCA {
		return pinnedRoot{}, ErrInvalidTrustAnchors
	}
	rootKUCount := countExtension(cert, oidKeyUsage)
	if rootKUCount > 1 || (rootKUCount == 1 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
		return pinnedRoot{}, ErrInvalidTrustAnchors
	}
	if cert.NotBefore.After(cert.NotAfter) {
		return pinnedRoot{}, ErrInvalidTrustAnchors
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pinnedRoot{
		der:           bytes.Clone(der),
		cert:          cert,
		pool:          pool,
		notBeforeUnix: cert.NotBefore.Unix(),
		notAfterUnix:  cert.NotAfter.Unix(),
	}, nil
}

func (r pinnedRoot) checkTime(unixSecs uint64) error {
	if unixSecs > math.MaxInt64 {
		return ErrInvalidCertificateChain
	}
	ts := int64(unixSecs)
	if ts < r.notBeforeUnix || ts > r.notAfterUnix {
		return ErrInvalidCertificateChain
	}
	return nil
}

func verifyChain(x5c [3]string, roots []pinnedRoot, unixSecs uint64) (*ecdsa.PublicKey, error) {
	rootDER, err := decodeCertificate(x5c[2])
	if err != nil {
		return nil, err
	}

	var matched *pinnedRoot
	for i := range roots {
		if bytes.Equal(roots[i].der, rootDER) {
			matched = &roots[i]
			break
		}
	}
	if matched == nil {
		return nil, ErrUntrustedRoot
	}
	if err := matched.checkTime(unixSecs); err != nil {
		return nil, err
	}

	leafDER, err := decodeCertificate(x5c[0])
	if err != nil {
		return nil, err
	}
	interDER, err := decodeCertificate(x5c[1])
	if err != nil {
		return nil, err
	}

	leafCert, err := parseSingleV3Cert(leafDER)
	if err != nil {
		return nil, err
	}
	interCert, err := parseSingleV3Cert(interDER)
	if err != nil {
		return nil, err
	}

	if err := checkProfiles(leafCert, interCert); err != nil {
		return nil, err
	}
	pubKey, err := leafECDSAP256PublicKey(leafCert)
	if err != nil {
		return nil, err
	}

	if err := checkAppStoreEKU(leafCert); err != nil {
		return nil, err
	}
	if err := checkAppStoreEKU(interCert); err != nil {
		return nil, err
	}

	verifyTime := time.Unix(int64(unixSecs), 0).UTC()
	if verifyTime.Before(leafCert.NotBefore) || verifyTime.After(leafCert.NotAfter) ||
		verifyTime.Before(interCert.NotBefore) || verifyTime.After(interCert.NotAfter) {
		return nil, ErrInvalidCertificateChain
	}

	// Enforce direct cryptographic links leaf -> intermediate -> pinned root
	// before and alongside x509.Certificate.Verify so the intermediate cannot
	// be bypassed by a leaf signed directly by the root.
	if err := interCert.CheckSignatureFrom(matched.cert); err != nil {
		return nil, ErrInvalidCertificateChain
	}
	if err := leafCert.CheckSignatureFrom(interCert); err != nil {
		return nil, ErrInvalidCertificateChain
	}

	interPool := x509.NewCertPool()
	interPool.AddCert(interCert)
	chains, err := leafCert.Verify(x509.VerifyOptions{
		Roots:         matched.pool,
		Intermediates: interPool,
		CurrentTime:   verifyTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	})
	if err != nil {
		return nil, ErrInvalidCertificateChain
	}

	for _, chain := range chains {
		if len(chain) == 3 &&
			bytes.Equal(chain[0].Raw, leafCert.Raw) &&
			bytes.Equal(chain[1].Raw, interCert.Raw) &&
			bytes.Equal(chain[2].Raw, matched.der) {
			return pubKey, nil
		}
	}
	return nil, ErrInvalidCertificateChain
}

func decodeCertificate(encoded string) ([]byte, error) {
	if len(encoded) == 0 || len(encoded) > maxCertificateBase64Bytes {
		return nil, ErrInvalidCertificateList
	}
	// Reject whitespace (which base64.StdEncoding ignores) and URL-safe chars.
	for i := range len(encoded) {
		b := encoded[i]
		isStd := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '='
		if !isStd {
			return nil, ErrInvalidCertificateList
		}
	}
	der, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(der) == 0 || len(der) > maxCertificateBytes {
		return nil, ErrInvalidCertificateList
	}
	return der, nil
}

func parseSingleV3Cert(der []byte) (*x509.Certificate, error) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(der, &raw)
	if err != nil || len(rest) != 0 {
		return nil, ErrInvalidCertificateProfile
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil || cert.Version != 3 {
		return nil, ErrInvalidCertificateProfile
	}
	return cert, nil
}

func countExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) int {
	count := 0
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oid) {
			count++
		}
	}
	return count
}

func findUniqueExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) (*pkix.Extension, int) {
	var found *pkix.Extension
	count := 0
	for i := range cert.Extensions {
		if cert.Extensions[i].Id.Equal(oid) {
			found = &cert.Extensions[i]
			count++
		}
	}
	return found, count
}

func checkProfiles(leaf, intermediate *x509.Certificate) error {
	if countExtension(leaf, oidAppleLeafMarker) != 1 {
		return ErrInvalidCertificateProfile
	}
	if countExtension(intermediate, oidAppleIntermediateMarker) != 1 {
		return ErrInvalidCertificateProfile
	}
	if countExtension(leaf, oidBasicConstraints) > 1 || countExtension(intermediate, oidBasicConstraints) > 1 {
		return ErrInvalidCertificateProfile
	}
	if leaf.IsCA || !intermediate.BasicConstraintsValid || !intermediate.IsCA {
		return ErrInvalidCertificateProfile
	}

	leafKUCount := countExtension(leaf, oidKeyUsage)
	if leafKUCount > 1 || (leafKUCount == 1 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return ErrInvalidCertificateProfile
	}
	interKUCount := countExtension(intermediate, oidKeyUsage)
	if interKUCount > 1 || (interKUCount == 1 && intermediate.KeyUsage&x509.KeyUsageCertSign == 0) {
		return ErrInvalidCertificateProfile
	}
	return nil
}

type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func leafECDSAP256PublicKey(leaf *x509.Certificate) (*ecdsa.PublicKey, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(leaf.RawSubjectPublicKeyInfo, &spki)
	if err != nil || len(rest) != 0 {
		return nil, ErrInvalidCertificateProfile
	}
	if !spki.Algorithm.Algorithm.Equal(oidECPublicKey) {
		return nil, ErrInvalidCertificateProfile
	}
	var curveOID asn1.ObjectIdentifier
	paramRest, err := asn1.Unmarshal(spki.Algorithm.Parameters.FullBytes, &curveOID)
	if err != nil || len(paramRest) != 0 || !curveOID.Equal(oidNamedCurveP256) {
		return nil, ErrInvalidCertificateProfile
	}
	if spki.PublicKey.BitLength != 65*8 || len(spki.PublicKey.Bytes) != 65 || spki.PublicKey.Bytes[0] != 0x04 {
		return nil, ErrInvalidCertificateProfile
	}

	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub == nil || pub.Curve != elliptic.P256() {
		return nil, ErrInvalidCertificateProfile
	}
	return pub, nil
}

func checkAppStoreEKU(cert *x509.Certificate) error {
	ext, count := findUniqueExtension(cert, oidExtKeyUsage)
	if count == 0 {
		return nil
	}
	if count > 1 || ext == nil {
		return ErrInvalidCertificateChain
	}
	var oids []asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(ext.Value, &oids)
	if err != nil || len(rest) != 0 || len(oids) == 0 {
		return ErrInvalidCertificateChain
	}
	for _, oid := range oids {
		if oid.Equal(oidCodeSigning) {
			return nil
		}
	}
	return ErrInvalidCertificateChain
}
