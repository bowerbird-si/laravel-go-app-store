package laravelappstore

import (
	"errors"
	"fmt"
	"slices"

	laravel "go.laravel.com"
	"go.laravel.com/config"

	appstore "github.com/bowerbird-si/laravel-go-app-store"
)

// Package installs App Store JWS verification in a Laravel for Go application
// as a shared [*Service].
//
// Its zero value installs the defaults. Package is immutable: [Package.Register]
// builds fresh state for each application, so one Package value may be shared
// across applications and parallel tests.
type Package struct {
	configure []func(cfg *Config)
}

// New returns the Laravel for Go App Store package. Each configure callback
// modifies [Config] after reading `APP_STORE_*` variables from the environment.
func New(configure ...func(cfg *Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register installs the App Store [*Service] on app. Returning an error
// prevents the application from starting.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return errors.New("laravelappstore: the package is nil: create it with New")
	}
	cfg := defaultConfig()
	cfg.readFrom(app.Env())
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}

	svc, err := buildService(cfg, app.Config().App.Env)
	if err != nil {
		return fmt.Errorf("laravelappstore: %w", err)
	}

	app.Services(svc)
	return nil
}

func buildService(cfg Config, env config.Environment) (*Service, error) {
	if cfg.envErr != nil {
		return nil, cfg.envErr
	}
	if cfg.MaxBodyBytes <= 0 {
		return nil, errors.New("APP_STORE_MAX_BODY_BYTES must be positive")
	}
	if cfg.Verifier != nil {
		return &Service{
			verifier:     cfg.Verifier,
			maxBodyBytes: cfg.MaxBodyBytes,
		}, nil
	}
	if cfg.MaxJWSBytes < 1 || cfg.MaxJWSBytes > appstore.MaxAllowedJWSBytes {
		return nil, appstore.ErrInvalidJWSLimit
	}
	if _, err := appstore.ParseEnvironment(string(cfg.Environment)); err != nil {
		return nil, err
	}

	if cfg.BundleID == "" && cfg.AppAppleID == nil && len(cfg.RootCertificatesDER) == 0 && len(cfg.AdditionalRootsDER) == 0 {
		if env == config.Production {
			return nil, ErrNotConfigured
		}
		return &Service{
			maxBodyBytes: cfg.MaxBodyBytes,
			err:          ErrNotConfigured,
		}, nil
	}

	opts := []appstore.VerifierOption{
		appstore.WithMaxJWSBytes(cfg.MaxJWSBytes),
	}
	if cfg.AppAppleID != nil {
		opts = append(opts, appstore.WithAppAppleID(*cfg.AppAppleID))
	}
	if cfg.RootCertificatesDER != nil {
		opts = append(opts, appstore.WithRootCertificatesDER(cloneDERList(cfg.RootCertificatesDER)))
	}
	for _, der := range cfg.AdditionalRootsDER {
		opts = append(opts, appstore.WithAdditionalRootDER(der))
	}

	verifier, err := appstore.NewVerifier(cfg.Environment, cfg.BundleID, opts...)
	if err != nil {
		return nil, err
	}
	return &Service{
		verifier:     verifier,
		maxBodyBytes: cfg.MaxBodyBytes,
	}, nil
}
