package appstore

import (
	"encoding/json"
)

// Environment selects the Apple App Store signing environment (`Production` or
// `Sandbox`). The Xcode local testing environment (`"Xcode"`) is intentionally
// unsupported.
type Environment string

const (
	// EnvironmentProduction is the live App Store environment.
	EnvironmentProduction Environment = "Production"
	// EnvironmentSandbox is the App Store sandbox environment.
	EnvironmentSandbox Environment = "Sandbox"
)

// ParseEnvironment parses `"Production"` or `"Sandbox"` strictly (case-sensitive).
func ParseEnvironment(raw string) (Environment, error) {
	switch raw {
	case string(EnvironmentProduction):
		return EnvironmentProduction, nil
	case string(EnvironmentSandbox):
		return EnvironmentSandbox, nil
	default:
		return "", ErrUnsupportedEnvironment
	}
}

// String returns `"Production"` or `"Sandbox"`.
func (e Environment) String() string {
	return string(e)
}

// MarshalJSON encodes e as `"Production"` or `"Sandbox"`.
func (e Environment) MarshalJSON() ([]byte, error) {
	if _, err := ParseEnvironment(string(e)); err != nil {
		return nil, err
	}
	return json.Marshal(string(e))
}

// UnmarshalJSON decodes and validates `"Production"` or `"Sandbox"`.
func (e *Environment) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	env, err := ParseEnvironment(raw)
	if err != nil {
		return err
	}
	*e = env
	return nil
}

// StoreKitTransaction is a verified StoreKit 2 transaction payload.
// Timestamp fields use Unix milliseconds.
type StoreKitTransaction struct {
	// TransactionID uniquely identifies this purchase or renewal.
	TransactionID string `json:"transactionId"`
	// OriginalTransactionID identifies the original purchase.
	OriginalTransactionID string `json:"originalTransactionId"`
	// ProductID is the in-app purchase product identifier.
	ProductID string `json:"productId"`
	// BundleID is the app bundle identifier.
	BundleID string `json:"bundleId"`
	// Environment is the App Store signing environment.
	Environment Environment `json:"environment"`
	// PurchaseDate is the purchase timestamp in Unix milliseconds.
	PurchaseDate *int64 `json:"purchaseDate,omitempty"`
	// OriginalPurchaseDate is the original purchase timestamp in Unix milliseconds.
	OriginalPurchaseDate *int64 `json:"originalPurchaseDate,omitempty"`
	// ExpiresDate is the subscription expiration timestamp in Unix milliseconds.
	ExpiresDate *int64 `json:"expiresDate,omitempty"`
	// RevocationDate is the refund or revocation timestamp in Unix milliseconds.
	RevocationDate *int64 `json:"revocationDate,omitempty"`
	// RevocationReason is the App Store reason code for revocation.
	RevocationReason *int32 `json:"revocationReason,omitempty"`
	// AppAccountToken is the app-supplied UUID linking the purchase to an account.
	AppAccountToken *string `json:"appAccountToken,omitempty"`
	// AppAppleID is the numeric App Store application identifier, when present.
	AppAppleID *int64 `json:"appAppleId,omitempty"`
	// SignedDate is the timestamp at which Apple signed the transaction.
	SignedDate *int64 `json:"signedDate,omitempty"`
	// InAppOwnershipType is the App Store ownership category.
	InAppOwnershipType *string `json:"inAppOwnershipType,omitempty"`
	// TransactionType is the App Store in-app purchase type (`type` on the wire).
	TransactionType *string `json:"type,omitempty"`
	// WebOrderLineItemID identifies the subscription purchase event across devices.
	WebOrderLineItemID *string `json:"webOrderLineItemId,omitempty"`
	// SubscriptionGroupIdentifier identifies the subscription group.
	SubscriptionGroupIdentifier *string `json:"subscriptionGroupIdentifier,omitempty"`
	// Storefront is the App Store storefront country or region code.
	Storefront *string `json:"storefront,omitempty"`
	// StorefrontID is the App Store storefront identifier.
	StorefrontID *string `json:"storefrontId,omitempty"`
	// Currency is the ISO 4217 purchase currency code.
	Currency *string `json:"currency,omitempty"`
	// Price is the purchase price in milliunits of Currency.
	Price *int64 `json:"price,omitempty"`
	// Quantity is the purchased quantity.
	Quantity *int32 `json:"quantity,omitempty"`
	// IsUpgraded reports whether this transaction precedes a subscription upgrade.
	IsUpgraded *bool `json:"isUpgraded,omitempty"`
	// OfferType is the App Store offer type code.
	OfferType *int32 `json:"offerType,omitempty"`
	// OfferIdentifier identifies the applied offer.
	OfferIdentifier *string `json:"offerIdentifier,omitempty"`
}

// RenewalInfo is verified App Store renewal information for an auto-renewable
// subscription. Timestamp fields use Unix milliseconds.
type RenewalInfo struct {
	// OriginalTransactionID identifies the original subscription purchase.
	OriginalTransactionID string `json:"originalTransactionId"`
	// AutoRenewProductID is the product identifier scheduled for auto-renewal.
	AutoRenewProductID *string `json:"autoRenewProductId,omitempty"`
	// ProductID is the current subscription product identifier.
	ProductID *string `json:"productId,omitempty"`
	// AutoRenewStatus is the App Store auto-renewal status code.
	AutoRenewStatus *int32 `json:"autoRenewStatus,omitempty"`
	// Environment is the App Store signing environment.
	Environment Environment `json:"environment"`
	// ExpirationIntent is the App Store reason code for expiration.
	ExpirationIntent *int32 `json:"expirationIntent,omitempty"`
	// GracePeriodExpiresDate is the billing grace period expiration timestamp.
	GracePeriodExpiresDate *int64 `json:"gracePeriodExpiresDate,omitempty"`
	// IsInBillingRetryPeriod reports whether Apple is retrying subscription billing.
	IsInBillingRetryPeriod *bool `json:"isInBillingRetryPeriod,omitempty"`
	// OfferIdentifier identifies the renewal offer.
	OfferIdentifier *string `json:"offerIdentifier,omitempty"`
	// OfferType is the App Store renewal offer type code.
	OfferType *int32 `json:"offerType,omitempty"`
	// PriceIncreaseStatus is the App Store status code for a pending price increase.
	PriceIncreaseStatus *int32 `json:"priceIncreaseStatus,omitempty"`
	// RecentSubscriptionStartDate is the start timestamp of the continuous subscription period.
	RecentSubscriptionStartDate *int64 `json:"recentSubscriptionStartDate,omitempty"`
	// RenewalDate is the scheduled renewal timestamp.
	RenewalDate *int64 `json:"renewalDate,omitempty"`
	// SignedDate is the timestamp at which Apple signed the renewal info.
	SignedDate *int64 `json:"signedDate,omitempty"`
	// RenewalPrice is the renewal price in milliunits of Currency.
	RenewalPrice *int64 `json:"renewalPrice,omitempty"`
	// Currency is the ISO 4217 renewal currency code.
	Currency *string `json:"currency,omitempty"`
	// EligibleWinBackOfferIDs lists win-back offers available to the customer.
	EligibleWinBackOfferIDs []string `json:"eligibleWinBackOfferIds,omitempty"`
}

// AppTransaction is a verified StoreKit 2 app transaction payload decoded from
// `signedAppTransactionInfo`. Timestamp fields use Unix milliseconds.
type AppTransaction struct {
	// BundleID is the app bundle identifier.
	BundleID string `json:"bundleId"`
	// ReceiptType is the App Store receipt environment (`Production` or `Sandbox`).
	ReceiptType Environment `json:"receiptType"`
	// AppAppleID is the numeric App Store application identifier, when present.
	AppAppleID *int64 `json:"appAppleId,omitempty"`
	// ApplicationVersion is the current app version string.
	ApplicationVersion *string `json:"applicationVersion,omitempty"`
	// VersionExternalIdentifier is the external version identifier.
	VersionExternalIdentifier *int64 `json:"versionExternalIdentifier,omitempty"`
	// OriginalPurchaseDate is the timestamp of the original app purchase.
	OriginalPurchaseDate *int64 `json:"originalPurchaseDate,omitempty"`
	// OriginalApplicationVersion is the app version originally purchased.
	OriginalApplicationVersion *string `json:"originalApplicationVersion,omitempty"`
	// DeviceVerification is the base64-encoded device verification value.
	DeviceVerification *string `json:"deviceVerification,omitempty"`
	// DeviceVerificationNonce is the UUID nonce used for DeviceVerification.
	DeviceVerificationNonce *string `json:"deviceVerificationNonce,omitempty"`
	// PreorderDate is the pre-order timestamp, if applicable.
	PreorderDate *int64 `json:"preorderDate,omitempty"`
	// ReceiptCreationDate is the timestamp when Apple signed the app transaction.
	ReceiptCreationDate *int64 `json:"receiptCreationDate,omitempty"`
	// AppTransactionID uniquely identifies the app transaction.
	AppTransactionID *string `json:"appTransactionId,omitempty"`
	// OriginalPlatform is the platform where the app was originally purchased.
	OriginalPlatform *string `json:"originalPlatform,omitempty"`
}

// ServerNotificationV2Payload is the verified outer App Store Server
// Notifications V2 payload. Exactly one of `Data`, `Summary`, `AppData`,
// `ExternalPurchaseToken`, or `UnclaimInfo` is non-nil on a valid notification.
type ServerNotificationV2Payload struct {
	// NotificationType is the App Store notification type (for example `DID_RENEW`).
	NotificationType string `json:"notificationType"`
	// Subtype is the optional App Store notification subtype.
	Subtype *string `json:"subtype,omitempty"`
	// NotificationUUID uniquely identifies the notification for deduplication.
	NotificationUUID string `json:"notificationUUID"`
	// Version is the notification schema version.
	Version *string `json:"version,omitempty"`
	// SignedDate is the App Store signing timestamp in Unix milliseconds.
	SignedDate *int64 `json:"signedDate,omitempty"`
	// Data carries app identity and signed purchase details, when applicable.
	Data *ServerNotificationData `json:"data,omitempty"`
	// Summary carries renewal-date extension summary details, when applicable.
	Summary *ServerNotificationSummary `json:"summary,omitempty"`
	// AppData carries signed app transaction details (for example `RESCIND_CONSENT`).
	AppData *ServerNotificationAppData `json:"appData,omitempty"`
	// ExternalPurchaseToken carries metadata for `EXTERNAL_PURCHASE_TOKEN`.
	ExternalPurchaseToken *ExternalPurchaseToken `json:"externalPurchaseToken,omitempty"`
	// UnclaimInfo carries group subscription unclaimed seat details for `UNCLAIM_SEATS`.
	UnclaimInfo *ServerNotificationUnclaimInfo `json:"unclaimInfo,omitempty"`
}

// ServerNotificationData carries app metadata and signed purchase JWS fields.
type ServerNotificationData struct {
	// BundleID is the app bundle identifier.
	BundleID string `json:"bundleId"`
	// Environment is the App Store signing environment.
	Environment Environment `json:"environment"`
	// AppAppleID is the numeric App Store application identifier.
	AppAppleID *int64 `json:"appAppleId,omitempty"`
	// BundleVersion is the app build version.
	BundleVersion *string `json:"bundleVersion,omitempty"`
	// Status is the App Store subscription status code.
	Status *int32 `json:"status,omitempty"`
	// SignedTransactionInfo is the compact JWS for the nested transaction.
	SignedTransactionInfo *string `json:"signedTransactionInfo,omitempty"`
	// SignedRenewalInfo is the compact JWS for the nested renewal information.
	SignedRenewalInfo *string `json:"signedRenewalInfo,omitempty"`
}

// ServerNotificationSummary summarizes an App Store renewal-date extension request.
type ServerNotificationSummary struct {
	// BundleID is the app bundle identifier.
	BundleID string `json:"bundleId"`
	// Environment is the App Store signing environment.
	Environment Environment `json:"environment"`
	// AppAppleID is the numeric App Store application identifier.
	AppAppleID *int64 `json:"appAppleId,omitempty"`
	// RequestIdentifier is the caller-supplied extension request identifier.
	RequestIdentifier *string `json:"requestIdentifier,omitempty"`
	// ProductID is the in-app purchase product identifier.
	ProductID *string `json:"productId,omitempty"`
	// StorefrontCountryCodes lists storefront codes covered by the request.
	StorefrontCountryCodes []string `json:"storefrontCountryCodes,omitempty"`
	// SucceededCount is the number of successfully extended subscriptions.
	SucceededCount *int64 `json:"succeededCount,omitempty"`
	// FailedCount is the number of subscriptions that failed to extend.
	FailedCount *int64 `json:"failedCount,omitempty"`
}

// ServerNotificationAppData carries app metadata and signed app transaction details.
type ServerNotificationAppData struct {
	// BundleID is the app bundle identifier.
	BundleID string `json:"bundleId"`
	// Environment is the App Store signing environment.
	Environment Environment `json:"environment"`
	// AppAppleID is the numeric App Store application identifier.
	AppAppleID *int64 `json:"appAppleId,omitempty"`
	// SignedAppTransactionInfo is the compact JWS for the nested app transaction.
	SignedAppTransactionInfo *string `json:"signedAppTransactionInfo,omitempty"`
}

// ExternalPurchaseToken carries metadata for `EXTERNAL_PURCHASE_TOKEN` notifications.
type ExternalPurchaseToken struct {
	// ExternalPurchaseID uniquely identifies the token (prefixed with `SANDBOX` in Sandbox).
	ExternalPurchaseID string `json:"externalPurchaseId"`
	// BundleID is the app bundle identifier.
	BundleID string `json:"bundleId"`
	// AppAppleID is the numeric App Store application identifier.
	AppAppleID *int64 `json:"appAppleId,omitempty"`
	// TokenCreationDate is the token creation timestamp in Unix milliseconds.
	TokenCreationDate *int64 `json:"tokenCreationDate,omitempty"`
	// TokenExpirationDate is the custom link token expiration timestamp.
	TokenExpirationDate *int64 `json:"tokenExpirationDate,omitempty"`
	// TokenType is the external purchase token type.
	TokenType *string `json:"tokenType,omitempty"`
}

// ServerNotificationUnclaimInfo carries unclaimed seat details for `UNCLAIM_SEATS`.
type ServerNotificationUnclaimInfo struct {
	// BundleID is the app bundle identifier.
	BundleID string `json:"bundleId"`
	// Environment is the App Store signing environment.
	Environment Environment `json:"environment"`
	// AppAppleID is the numeric App Store application identifier.
	AppAppleID *int64 `json:"appAppleId,omitempty"`
	// OriginalTransactionID identifies the group subscription.
	OriginalTransactionID *string `json:"originalTransactionId,omitempty"`
	// UnclaimSeatIDs lists seat claim identifiers automatically unclaimed by Apple.
	UnclaimSeatIDs []string `json:"unclaimSeatIds,omitempty"`
}

// VerifiedNotification holds a cryptographically verified outer notification
// payload along with every verified nested signed payload present on it.
type VerifiedNotification struct {
	// Payload is the verified outer notification payload.
	Payload ServerNotificationV2Payload
	// Transaction is the verified nested transaction from `data.signedTransactionInfo`, if present.
	Transaction *StoreKitTransaction
	// RenewalInfo is the verified nested renewal information from `data.signedRenewalInfo`, if present.
	RenewalInfo *RenewalInfo
	// AppTransaction is the verified nested app transaction from `appData.signedAppTransactionInfo`, if present.
	AppTransaction *AppTransaction
}
