package appstore

import "maps"

// EntitlementStatus describes a transaction's entitlement state at a chosen
// Unix millisecond timestamp.
type EntitlementStatus uint8

const (
	// EntitlementActive indicates an unrevoked, non-superseded transaction with
	// no past or current expiration timestamp.
	EntitlementActive EntitlementStatus = iota
	// EntitlementExpired indicates a transaction expiring at or before the
	// evaluated timestamp.
	EntitlementExpired
	// EntitlementRevoked indicates a transaction carrying a revocation timestamp.
	EntitlementRevoked
	// EntitlementSuperseded indicates a transaction whose `isUpgraded` flag is
	// true because it was replaced by a subscription upgrade. Callers should
	// resolve the replacement transaction to determine current service.
	EntitlementSuperseded
)

// String returns `"active"`, `"expired"`, `"revoked"`, or `"superseded"`.
func (s EntitlementStatus) String() string {
	switch s {
	case EntitlementExpired:
		return "expired"
	case EntitlementRevoked:
		return "revoked"
	case EntitlementSuperseded:
		return "superseded"
	default:
		return "active"
	}
}

// EntitlementStatus evaluates revocation, upgrade supersession, and expiry at
// nowMs (Unix milliseconds).
//
// Precedence: [EntitlementRevoked] (when `RevocationDate != nil`) overrides
// [EntitlementSuperseded] (when `IsUpgraded != nil && *IsUpgraded`), which
// overrides [EntitlementExpired] (when `ExpiresDate != nil && *ExpiresDate <= nowMs`).
// A superseded transaction is never reported as [EntitlementActive] even when
// its expiration timestamp is still in the future; resolve the replacement
// transaction to determine the customer's current entitlement.
func (t StoreKitTransaction) EntitlementStatus(nowMs int64) EntitlementStatus {
	if t.RevocationDate != nil {
		return EntitlementRevoked
	}
	if t.IsUpgraded != nil && *t.IsUpgraded {
		return EntitlementSuperseded
	}
	if t.ExpiresDate != nil && *t.ExpiresDate <= nowMs {
		return EntitlementExpired
	}
	return EntitlementActive
}

// ProductTierMap maps verified App Store product identifiers to caller-defined
// application tier names, with an optional fallback tier for unmapped, expired,
// revoked, or superseded transactions.
type ProductTierMap struct {
	tiers       map[string]string
	defaultTier *string
}

// NewProductTierMap creates an empty [ProductTierMap] with no fallback tier.
func NewProductTierMap() *ProductTierMap {
	return &ProductTierMap{
		tiers: make(map[string]string),
	}
}

// Insert registers tier for productID, returning the previous tier and true if
// productID was already mapped.
func (m *ProductTierMap) Insert(productID, tier string) (prev string, replaced bool) {
	if m.tiers == nil {
		m.tiers = make(map[string]string)
	}
	prev, replaced = m.tiers[productID]
	m.tiers[productID] = tier
	return prev, replaced
}

// WithDefaultTier sets the fallback tier used for unmapped products and
// expired, revoked, or superseded transactions, returning a copy with the
// fallback set.
func (m *ProductTierMap) WithDefaultTier(tier string) *ProductTierMap {
	cp := &ProductTierMap{
		tiers: make(map[string]string),
	}
	if m != nil && len(m.tiers) > 0 {
		cp.tiers = maps.Clone(m.tiers)
	}
	v := tier
	cp.defaultTier = &v
	return cp
}

// Resolve looks up the tier for productID, falling back to the default tier if
// configured.
func (m *ProductTierMap) Resolve(productID string) (string, bool) {
	if m == nil {
		return "", false
	}
	if tier, ok := m.tiers[productID]; ok {
		return tier, true
	}
	if m.defaultTier != nil {
		return *m.defaultTier, true
	}
	return "", false
}

// ResolveTransaction resolves a verified [StoreKitTransaction] at nowMs (Unix
// milliseconds). Expired, revoked, and superseded (`isUpgraded == true`)
// transactions receive the fallback tier if configured, or `("", false)`
// otherwise; for upgraded subscriptions, callers should resolve the replacement
// transaction instead.
func (m *ProductTierMap) ResolveTransaction(tx StoreKitTransaction, nowMs int64) (string, bool) {
	if m == nil {
		return "", false
	}
	switch tx.EntitlementStatus(nowMs) {
	case EntitlementActive:
		return m.Resolve(tx.ProductID)
	default:
		if m.defaultTier != nil {
			return *m.defaultTier, true
		}
		return "", false
	}
}
