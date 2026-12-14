package appstore

import (
	"strings"
	"testing"
)

// FuzzAuthenticatedPayloads feeds arbitrary JSON bytes directly into the strict
// RFC 7493 object parser, identity claim validators, and all four payload
// decoders (transaction, renewal, app transaction, and all five V2 notification
// containers) without wasting fuzz budget on repeated X.509 verification.
func FuzzAuthenticatedPayloads(f *testing.F) {
	v, err := NewVerifier(
		EnvironmentProduction,
		"com.example.app",
		WithAppAppleID(123456789),
	)
	if err != nil {
		f.Fatalf("NewVerifier: %v", err)
	}

	f.Add([]byte(`{"transactionId":"1","originalTransactionId":"1","productId":"com.example.sub","bundleId":"com.example.app","environment":"Production","appAppleId":123456789,"isUpgraded":true}`))
	f.Add([]byte(`{"originalTransactionId":"1","environment":"Production","eligibleWinBackOfferIds":["offer-1"]}`))
	f.Add([]byte(`{"bundleId":"com.example.app","receiptType":"Production","appAppleId":123456789}`))
	f.Add([]byte(`{"notificationType":"DID_RENEW","notificationUUID":"uuid-1","data":{"bundleId":"com.example.app","environment":"Production","appAppleId":123456789}}`))
	f.Add([]byte(`{"notificationType":"EXTERNAL_PURCHASE_TOKEN","notificationUUID":"uuid-2","externalPurchaseToken":{"externalPurchaseId":"EXT_1","bundleId":"com.example.app","appAppleId":123456789}}`))
	f.Add([]byte(`{"transactionId":"1","originalTransactionId":"1","productId":"p","bundleId":"com.example.app","environment":"Production","extra":{"a":1,"a":2}}`))

	f.Fuzz(func(_ *testing.T, payload []byte) {
		fields, err := parseStrictJSONObject(payload)
		if err != nil {
			return
		}

		if claims, err := extractAppClaims(fields); err == nil {
			_ = v.checkIdentity(claims, false)
			_ = v.checkIdentity(claims, true)
		}
		if envStr, err := optionalString(fields, "environment"); err == nil {
			_ = v.checkEnvironment(envStr)
		}
		if receiptType, err := optionalString(fields, "receiptType"); err == nil {
			_ = v.checkEnvironment(receiptType)
		}
		if extRaw, ok := nonNullField(fields, "externalPurchaseToken"); ok {
			if ef, err := parseStrictJSONObject(extRaw); err == nil {
				if id, err := optionalString(ef, "externalPurchaseId"); err == nil && id != nil && *id != "" {
					env := string(EnvironmentProduction)
					if strings.HasPrefix(*id, "SANDBOX") {
						env = string(EnvironmentSandbox)
					}
					_ = v.checkEnvironment(&env)
				}
			}
		}

		_, _ = decodeStoreKitTransaction(fields)
		_, _ = decodeRenewalInfo(fields)
		_, _ = decodeAppTransaction(fields)
		_, _ = decodeNotificationPayload(fields)
	})
}
