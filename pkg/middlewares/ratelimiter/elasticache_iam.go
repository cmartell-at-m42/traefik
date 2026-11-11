package ratelimiter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
)

const (
	elastiCacheSigningName = "elasticache"
	// ElastiCache rejects IAM tokens older than 15 minutes, but only checks them when a connection authenticates.
	elastiCacheTokenExpiry = 15 * time.Minute
	// SHA-256 of the empty body of the presigned connect request.
	emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

type loadAWSConfigFunc func(ctx context.Context, optFns ...func(*config.LoadOptions) error) (aws.Config, error)

// elastiCacheIAMAuth signs a fresh ElastiCache IAM token for every new Redis connection.
// Signing per connection, rather than caching a token, keeps a token from outliving the temporary credentials that signed it.
type elastiCacheIAMAuth struct {
	userID     string
	cacheName  string
	region     string
	serverless bool

	signer     *v4.Signer
	now        func() time.Time
	loadConfig loadAWSConfigFunc

	mu             sync.Mutex
	credentials    aws.CredentialsProvider
	resolvedRegion string
}

func newElastiCacheIAMAuth(cfg *dynamic.ElastiCacheIAM) (*elastiCacheIAMAuth, error) {
	if cfg.UserID == "" {
		return nil, errors.New("elastiCacheIAM.userID is required")
	}
	if cfg.CacheName == "" {
		return nil, errors.New("elastiCacheIAM.cacheName is required")
	}

	return &elastiCacheIAMAuth{
		userID: cfg.UserID,
		// ElastiCache lowercases cache names at creation, and the signed host must match.
		cacheName:  strings.ToLower(cfg.CacheName),
		region:     cfg.Region,
		serverless: cfg.Serverless,
		signer:     v4.NewSigner(),
		now:        time.Now,
		loadConfig: config.LoadDefaultConfig,
	}, nil
}

// Credentials implements the go-redis CredentialsProviderContext signature, which is called on every new connection.
func (a *elastiCacheIAMAuth) Credentials(ctx context.Context) (string, string, error) {
	provider, region, err := a.awsCredentials(ctx)
	if err != nil {
		return "", "", err
	}

	creds, err := provider.Retrieve(ctx)
	if err != nil {
		return "", "", fmt.Errorf("retrieving AWS credentials: %w", err)
	}

	token, err := a.token(ctx, creds, region, a.now())
	if err != nil {
		return "", "", err
	}

	return a.userID, token, nil
}

// awsCredentials loads the AWS configuration on first use, so that building the middleware never waits on the network.
func (a *elastiCacheIAMAuth) awsCredentials(ctx context.Context) (aws.CredentialsProvider, string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.credentials != nil {
		return a.credentials, a.resolvedRegion, nil
	}

	opts := []func(*config.LoadOptions) error{
		// Refreshing credentials ahead of their expiry keeps a token from being signed by credentials that expire before AUTH reaches the server.
		config.WithCredentialsCacheOptions(func(o *aws.CredentialsCacheOptions) {
			o.ExpiryWindow = time.Minute
		}),
	}
	if a.region != "" {
		opts = append(opts, config.WithRegion(a.region))
	}

	cfg, err := a.loadConfig(ctx, opts...)
	if err != nil {
		return nil, "", fmt.Errorf("loading AWS configuration: %w", err)
	}
	if cfg.Region == "" {
		return nil, "", errors.New("no AWS region configured for ElastiCache IAM authentication")
	}
	if cfg.Credentials == nil {
		return nil, "", errors.New("no AWS credentials configured for ElastiCache IAM authentication")
	}

	a.credentials = cfg.Credentials
	a.resolvedRegion = cfg.Region

	return a.credentials, a.resolvedRegion, nil
}

// token builds the IAM auth token: a SigV4-presigned connect request to the cache name, without its scheme.
// See https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/auth-iam.html.
func (a *elastiCacheIAMAuth) token(ctx context.Context, creds aws.Credentials, region string, signingTime time.Time) (string, error) {
	query := url.Values{}
	query.Set("Action", "connect")
	query.Set("User", a.userID)
	if a.serverless {
		query.Set("ResourceType", "ServerlessCache")
	}
	query.Set("X-Amz-Expires", strconv.Itoa(int(elastiCacheTokenExpiry/time.Second)))

	u := url.URL{Scheme: "http", Host: a.cacheName, Path: "/", RawQuery: query.Encode()}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", fmt.Errorf("creating ElastiCache connect request: %w", err)
	}

	signed, _, err := a.signer.PresignHTTP(ctx, creds, req, emptyPayloadSHA256, elastiCacheSigningName, region, signingTime)
	if err != nil {
		return "", fmt.Errorf("signing ElastiCache IAM token: %w", err)
	}

	return strings.TrimPrefix(signed, "http://"), nil
}
