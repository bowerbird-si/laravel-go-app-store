// Package laravelappstore integrates github.com/bowerbird-si/laravel-go-app-store
// with Laravel for Go (go.laravel.com v0.7.0).
//
// Register [Package] with [New] on your application to configure a shared
// [*appstore.Verifier] from `APP_STORE_*` environment variables and install
// [*Service] on the application container. Protect App Store Server
// Notifications V2 webhook routes with [VerifyNotification] (typically on
// `Routes.Bare` or `Routes.API` so CSRF middleware does not reject Apple's
// signed POST requests) and retrieve the verified notification in handlers via
// [VerifiedNotificationFrom].
//
// Under Laravel for Go v0.7.0's default global middleware stack,
// `go.laravel.com/middleware.SpoofMethods` inspects POST requests carrying
// `X-HTTP-Method-Override` or `_method` query/form fields before route
// middleware runs. Mount webhook routes without method spoofing if upstream
// proxies or clients could inject override headers.
//
// Laravel for Go v0.7.0 also applies `web.Limits.Body` (2 MiB default) to
// requests. If you configure [VerifyNotification.WithMaxBodyBytes] above
// 2 MiB, raise the route's matching `Limits.Body` so the framework does not
// reject the request first.
package laravelappstore
