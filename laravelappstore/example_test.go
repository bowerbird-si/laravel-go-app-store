package laravelappstore_test

import (
	"context"
	"fmt"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
	"github.com/bowerbird-si/laravel-go-app-store/laravelappstore"
)

func ExampleNew() {
	cfg := config.Default()
	cfg.App.Env = config.Testing
	cfg.App.Key = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

	app, err := laravel.New(laravel.Options{
		Config: cfg,
		Packages: []laravel.Package{
			laravelappstore.New(func(c *laravelappstore.Config) {
				c.Environment = appstore.EnvironmentSandbox
				c.BundleID = "com.example.app"
			}),
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Post("/webhooks/app-store", func(r *web.Request) *web.Response {
					note, ok := laravelappstore.VerifiedNotificationFrom(r)
					if !ok {
						return web.Abort(401)
					}
					return web.Text(note.Payload.NotificationUUID)
				}).Middleware(laravelappstore.VerifyFromApp())
			},
		},
	})
	if err != nil {
		panic(err)
	}
	defer app.Close()

	svc := laravelappstore.From(app.Context(context.Background()))
	fmt.Println(svc.ConfigError() == nil)
	// Output: true
}
