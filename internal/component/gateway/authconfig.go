/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package gateway renders the HyperFleet gateway's Authorino AuthConfig. The
// builders are pure functions and never touch the cluster.
//
// Authorino keys and values are written as literals so each builder reads like
// the YAML it renders; goconst would otherwise force constants for them.
//
//nolint:goconst
package gateway

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	hyperfleetv1alpha1 "github.com/openshift-hyperfleet/hyperfleet-operator/api/v1alpha1"
	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/authorino"
	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/component"
	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/tenant"
)

const gatewayServiceName = "hyperfleet-gateway"
const AuthorinoName = "authorino"

const (
	AuthConfigName = "hyperfleet-auth"

	// WristbandAlgorithm is the only algorithm the API verifies. The signing
	// Secrets must hold an RSA key for RS256.
	WristbandAlgorithm = "RS256"

	claimHFSystem   = "hf_system"
	claimHFIdentity = "hf_identity"
	selHFSystem     = "auth.identity." + claimHFSystem
	selHFIdentity   = "auth.identity." + claimHFIdentity
	systemTrue      = "true"
)

// WristbandIssuer is the issuer URL the API validates wristbands against.
func WristbandIssuer(namespace string) string {
	return authorino.WristbandIssuer(AuthorinoName, namespace, AuthConfigName, "wristband")
}

// Render an AuthConfig with which Authorino authenticates machine
// and human callers, authorizes them, and exchanges the result for a wristband
// carrying the tenant claims, which is all the API trusts.
//
// The wristband is signed with the first of signingKeys and every key is
// published; the caller owns provisioning and rotating the Secrets, this only
// lists them. It fails when two identity providers have the same issuer, or
// when signingKeys is empty, repeats a name, or is not RS256.
func AuthConfig(
	cr *hyperfleetv1alpha1.HyperFleetConfig,
	namespace string,
	model tenant.Model,
	machineSAs []string,
	signingKeys []authorino.SigningKeyRef,
) (*unstructured.Unstructured, error) {
	keyRefs, err := authorino.SigningKeyRefs(signingKeys, WristbandAlgorithm)
	if err != nil {
		return nil, err
	}

	authn := cr.Spec.Authentication
	audience := authn.Audience
	if audience == "" {
		audience = hyperfleetv1alpha1.DefaultAuthenticationAudience
	}

	authBlocks, err := authentication(audience, authn.IdentityProviders, model)
	if err != nil {
		return nil, err
	}

	return authorino.AuthConfig(AuthConfigName, namespace,
		component.Identity{Name: gatewayServiceName, Component: "gateway", Instance: cr.Name}.Labels(),
		map[string]any{
			// Authorino enforces host uniqueness across its watch scope, so only
			// namespace-qualified names are claimed; a bare Service name or
			// localhost would collide with another install or AuthConfig.
			"hosts": []any{
				fmt.Sprintf("%s.%s.svc", gatewayServiceName, namespace),
				fmt.Sprintf("%s.%s.svc.cluster.local", gatewayServiceName, namespace),
			},
			"authentication": authBlocks,
			"authorization":  authorization(namespace, model, machineSAs),
			"response":       response(namespace, audience, model, keyRefs),
		}), nil
}

func authentication(audience string, providers []hyperfleetv1alpha1.IdentityProvider, model tenant.Model) (map[string]any, error) {
	blocks := map[string]any{
		// Selecting by scheme avoids a TokenReview on every human request and
		// issuer collisions between ServiceAccount tokens and human JWTs.
		"hyperfleet-components": map[string]any{
			"when": []any{map[string]any{
				"predicate": "request.headers['authorization'].startsWith('ServiceAccount ')",
			}},
			"kubernetesTokenReview": map[string]any{"audiences": []any{audience}},
			"credentials": map[string]any{
				"authorizationHeader": map[string]any{"prefix": "ServiceAccount"},
			},
			"overrides": map[string]any{
				"hf_system": map[string]any{"value": "true"},
			},
		},
	}

	issuers := map[string]struct{}{}
	for _, p := range providers {
		// Authorino compares the issuer with the token's iss claim as is.
		issuer := p.Issuer
		if _, dup := issuers[issuer]; dup {
			return nil, fmt.Errorf("identity providers have the same issuer %q", issuer)
		}
		issuers[issuer] = struct{}{}

		// A misspelled key must not silently fall back to the preset: for a
		// provider whose administrators control the claim, that would defeat the
		// tenant binding the CR meant to set.
		for _, key := range slices.Sorted(maps.Keys(p.TenantDimensions)) {
			if !slices.ContainsFunc(model, func(d tenant.Dimension) bool { return d.Key == key }) {
				return nil, fmt.Errorf("identity provider %q sets unknown tenant dimension %q; the bundle defines %s", p.Issuer, key, dimensionKeys(model))
			}
		}

		identityClaim := p.IdentityClaim
		if identityClaim == "" {
			identityClaim = "sub"
		}
		// Overrides, not defaults: defaults keep a token-supplied value, which
		// would let an identity provider admin mint an arbitrary tenant.
		overrides := map[string]any{
			"hf_system":   map[string]any{"value": "false"},
			"hf_identity": authorino.Expression(fmt.Sprintf("auth.identity[%q]", identityClaim)),
		}
		for _, d := range model {
			// An unlisted dimension has no override on purpose: it falls back to
			// the bundle preset, so the token's own claim of that name is
			// trusted and reaches the wristband. Documented in the CR reference.
			src := p.TenantDimensions[d.Key]
			switch {
			case src.Value != "":
				overrides[d.Claim] = authorino.Literal(src.Value)
			// A claim with the dimension's own name already reaches the
			// wristband from the token; only a renamed one needs mapping.
			case src.Claim != "" && src.Claim != d.Claim:
				overrides[d.Claim] = authorino.Expression(authorino.GuardedClaim(src.Claim))
			}
		}

		blocks[authorino.ProviderKey(issuer, blocks)] = map[string]any{
			"when": []any{map[string]any{
				"predicate": "request.headers['authorization'].startsWith('Bearer ')",
			}},
			"jwt": map[string]any{
				// issuerUrl discovers OIDC configuration/JWKS; issuer and audiences
				// enforce the JWT claims.
				"issuerUrl": issuer,
				"issuer":    issuer,
				"audiences": []any{audience},
			},
			// No credentials: Authorino defaults to the Authorization header with
			// the Bearer prefix.
			"overrides": overrides,
		}
	}
	return blocks, nil
}

func authorization(namespace string, model tenant.Model, machineSAs []string) map[string]any {
	humanOnly := authorino.When(selHFSystem, "neq", systemTrue)

	// Audience alone is not a credential: machine callers must be one of the
	// listed ServiceAccounts in this namespace.
	subjectPattern := authorino.ServiceAccountSubjectPattern(namespace, machineSAs)

	rules := map[string]any{
		// hf_identity is an override, so the type check sees the value the
		// wristband will carry: a numeric sub or a groups array is denied here.
		"require-identity": map[string]any{
			"when": []any{humanOnly},
			"patternMatching": map[string]any{"patterns": []any{
				authorino.When(selHFIdentity, "neq", ""),
				map[string]any{"predicate": `type(auth.identity["hf_identity"]) == string`},
			}},
		},
		"restrict-system-subjects": authorino.Rule(authorino.When(selHFSystem, "eq", systemTrue), "auth.identity.user.username", "matches", subjectPattern),
	}
	for _, d := range model {
		name := strings.ReplaceAll(d.Key, "_", "-")
		if d.Required {
			rules["require-"+name] = authorino.Rule(humanOnly, "auth.identity."+d.Claim, "neq", "")
		}
		// A dimension claim is one string. The API rejects any other type, and an
		// array (a groups claim mapped onto a dimension, say) has no safe single
		// value to pick, so such a token is denied here.
		rules["require-string-"+name] = authorino.PredicateRule(humanOnly,
			fmt.Sprintf("!(%[1]q in auth.identity) || type(auth.identity[%[1]q]) == string", d.Claim))
	}
	return rules
}

func dimensionKeys(model tenant.Model) string {
	keys := make([]string, len(model))
	for i, d := range model {
		keys[i] = d.Key
	}
	return strings.Join(keys, ", ")
}

func response(namespace, audience string, model tenant.Model, signingKeyRefs []any) map[string]any {
	customClaims := map[string]any{
		"aud":           authorino.Literal(audience),
		"sub":           authorino.Expression(fmt.Sprintf("%s == '%s' ? auth.identity.user.username : %s", selHFSystem, systemTrue, selHFIdentity)),
		claimHFIdentity: authorino.Selector(selHFIdentity),
		claimHFSystem:   authorino.Selector(selHFSystem),
	}
	for _, d := range model {
		customClaims[d.Claim] = authorino.Expression(authorino.GuardedClaim(d.Claim))
	}

	// No response headers: in EDGE+API the API ignores tenant and system
	// headers and trusts only these wristband claims.
	return map[string]any{
		"success": map[string]any{
			"dynamicMetadata": map[string]any{
				"wristband": authorino.Wristband(WristbandIssuer(namespace), signingKeyRefs, customClaims),
			},
		},
	}
}
