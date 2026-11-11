package ratelimiter

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/types"
	"golang.org/x/time/rate"
)

func TestElastiCacheIAMAuth_token(t *testing.T) {
	signingTime := time.Date(2026, 11, 10, 18, 30, 0, 0, time.UTC)

	// Expected tokens come from an independent SigV4 implementation that was validated against a live IAM-enabled cache.
	testCases := []struct {
		desc         string
		sessionToken string
		serverless   bool
		expected     string
	}{
		{
			desc:     "long-term credentials",
			expected: "my-cache/?Action=connect&User=traefik-ratelimit&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIDEXAMPLE%2F20261110%2Fus-east-1%2Felasticache%2Faws4_request&X-Amz-Date=20261110T183000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Signature=8511e514d5a5d33c7633186fb24b53c2be1bbff616cbe23dc74bdfadc516933c",
		},
		{
			desc:         "temporary credentials",
			sessionToken: "IQoJb3JpZ2luX2VjEXAMPLE/token+with=specials",
			expected:     "my-cache/?Action=connect&User=traefik-ratelimit&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIDEXAMPLE%2F20261110%2Fus-east-1%2Felasticache%2Faws4_request&X-Amz-Date=20261110T183000Z&X-Amz-Expires=900&X-Amz-Security-Token=IQoJb3JpZ2luX2VjEXAMPLE%2Ftoken%2Bwith%3Dspecials&X-Amz-SignedHeaders=host&X-Amz-Signature=8778f1d0dfb0fceb100e11a082d66cc56bd35aedf97b034dbb8b5318a6ad59b2",
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			auth, err := newElastiCacheIAMAuth(&dynamic.ElastiCacheIAM{UserID: "traefik-ratelimit", CacheName: "my-cache"})
			require.NoError(t, err)

			creds := aws.Credentials{
				AccessKeyID:     "AKIDEXAMPLE",
				SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
				SessionToken:    test.sessionToken,
			}

			token, err := auth.token(t.Context(), creds, "us-east-1", signingTime)
			require.NoError(t, err)

			assert.Equal(t, parseToken(t, test.expected), parseToken(t, token))
		})
	}
}

func TestElastiCacheIAMAuth_token_serverless(t *testing.T) {
	auth, err := newElastiCacheIAMAuth(&dynamic.ElastiCacheIAM{UserID: "traefik-ratelimit", CacheName: "my-serverless-cache", Serverless: true})
	require.NoError(t, err)

	token, err := auth.token(t.Context(), aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret"}, "us-east-1", time.Now())
	require.NoError(t, err)

	query := parseToken(t, token)
	assert.Equal(t, "ServerlessCache", query.Get("ResourceType"))
	assert.Contains(t, query.Get("X-Amz-SignedHeaders"), "host")
}

func TestElastiCacheIAMAuth_Credentials(t *testing.T) {
	testCases := []struct {
		desc        string
		region      string
		awsConfig   aws.Config
		loadErr     error
		expectedErr string
	}{
		{
			desc:      "region from SDK",
			awsConfig: aws.Config{Region: "eu-west-1", Credentials: staticCredentials()},
		},
		{
			desc:      "explicit region",
			region:    "eu-west-1",
			awsConfig: aws.Config{Credentials: staticCredentials()},
		},
		{
			desc:        "no region",
			awsConfig:   aws.Config{Credentials: staticCredentials()},
			expectedErr: "no AWS region configured for ElastiCache IAM authentication",
		},
		{
			desc:        "configuration error",
			loadErr:     errors.New("boom"),
			expectedErr: "loading AWS configuration: boom",
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			auth, err := newElastiCacheIAMAuth(&dynamic.ElastiCacheIAM{UserID: "traefik-ratelimit", CacheName: "my-cache", Region: test.region})
			require.NoError(t, err)

			auth.loadConfig = func(_ context.Context, optFns ...func(*config.LoadOptions) error) (aws.Config, error) {
				if test.loadErr != nil {
					return aws.Config{}, test.loadErr
				}

				var opts config.LoadOptions
				for _, fn := range optFns {
					require.NoError(t, fn(&opts))
				}

				cfg := test.awsConfig
				if opts.Region != "" {
					cfg.Region = opts.Region
				}
				return cfg, nil
			}

			username, password, err := auth.Credentials(t.Context())
			if test.expectedErr != "" {
				require.EqualError(t, err, test.expectedErr)
				return
			}
			require.NoError(t, err)

			assert.Equal(t, "traefik-ratelimit", username)
			assert.Contains(t, parseToken(t, password).Get("X-Amz-Credential"), "/eu-west-1/elasticache/aws4_request")
		})
	}
}

func TestNewRedisLimiter_elastiCacheIAM(t *testing.T) {
	testCases := []struct {
		desc        string
		redis       dynamic.Redis
		expectedErr string
	}{
		{
			desc:  "valid",
			redis: dynamic.Redis{TLS: &types.ClientTLS{}, ElastiCacheIAM: &dynamic.ElastiCacheIAM{UserID: "user", CacheName: "cache"}},
		},
		{
			desc:        "with password",
			redis:       dynamic.Redis{TLS: &types.ClientTLS{}, Password: "secret", ElastiCacheIAM: &dynamic.ElastiCacheIAM{UserID: "user", CacheName: "cache"}},
			expectedErr: "redis username and password cannot be set together with elastiCacheIAM",
		},
		{
			desc:        "without TLS",
			redis:       dynamic.Redis{ElastiCacheIAM: &dynamic.ElastiCacheIAM{UserID: "user", CacheName: "cache"}},
			expectedErr: "elastiCacheIAM requires redis TLS to be configured",
		},
		{
			desc:        "without user ID",
			redis:       dynamic.Redis{TLS: &types.ClientTLS{}, ElastiCacheIAM: &dynamic.ElastiCacheIAM{CacheName: "cache"}},
			expectedErr: "creating ElastiCache IAM authentication: elastiCacheIAM.userID is required",
		},
		{
			desc:        "without cache name",
			redis:       dynamic.Redis{TLS: &types.ClientTLS{}, ElastiCacheIAM: &dynamic.ElastiCacheIAM{UserID: "user"}},
			expectedErr: "creating ElastiCache IAM authentication: elastiCacheIAM.cacheName is required",
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			redisConfig := test.redis
			redisConfig.Endpoints = []string{"localhost:6379"}

			_, err := newRedisLimiter(t.Context(), rate.Limit(1), 1, time.Second, 1, dynamic.RateLimit{Redis: &redisConfig}, nil)
			if test.expectedErr != "" {
				require.EqualError(t, err, test.expectedErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func staticCredentials() aws.CredentialsProvider {
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "secret", SessionToken: "session"}, nil
	})
}

func parseToken(t *testing.T, token string) url.Values {
	t.Helper()

	host, rawQuery, ok := strings.Cut(token, "/?")
	require.True(t, ok)
	require.NotEmpty(t, host)

	query, err := url.ParseQuery(rawQuery)
	require.NoError(t, err)
	query.Set("Host", host)

	return query
}
