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

// Package authorino provides pure helpers shared by the AuthConfig renderers.
// Nothing here touches the cluster.
package authorino

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// WristbandTokenDuration is the validity, in seconds, of every minted wristband.
const WristbandTokenDuration = int64(300)

const oidcPort = 8083

var authConfigGVK = schema.GroupVersionKind{Group: "authorino.kuadrant.io", Version: "v1beta3", Kind: "AuthConfig"}

var nonAlnum = regexp.MustCompile(`[^a-z0-9]+`)

// ProviderKey derives a stable Authorino authentication block key from an
// issuer URL, de-duplicating against already-used keys with a hash suffix.
func ProviderKey(issuer string, blocks map[string]any) string {
	raw := strings.ToLower(issuer)
	if u, err := url.Parse(issuer); err == nil {
		raw = strings.ToLower(u.Host + u.Path)
	}
	key := strings.Trim(nonAlnum.ReplaceAllString(raw, "-"), "-")
	if _, taken := blocks[key]; taken {
		sum := sha256.Sum256([]byte(issuer))
		base := key + "-" + hex.EncodeToString(sum[:])[:8]
		// The suffixed key can itself belong to an issuer that sanitizes to it.
		key = base
		for n := 2; ; n++ {
			if _, taken := blocks[key]; !taken {
				return key
			}
			key = fmt.Sprintf("%s-%d", base, n)
		}
	}
	return key
}

// GuardedClaim yields "" for an absent claim; reading it unguarded renders a
// nil value that poisons the API's tenant containment matching.
func GuardedClaim(claim string) string {
	return fmt.Sprintf("%[1]q in auth.identity ? auth.identity[%[1]q] : ''", claim)
}

func When(sel, operator, value string) map[string]any {
	return map[string]any{"selector": sel, "operator": operator, "value": value}
}

func Literal(v string) map[string]any    { return map[string]any{"value": v} }
func Expression(e string) map[string]any { return map[string]any{"expression": e} }
func Selector(s string) map[string]any   { return map[string]any{"selector": s} }

func Predicate(p string) map[string]any { return map[string]any{"predicate": p} }

func PatternMatching(patterns ...map[string]any) map[string]any {
	anyPatterns := make([]any, len(patterns))
	for i, p := range patterns {
		anyPatterns[i] = p
	}
	return map[string]any{"patternMatching": map[string]any{"patterns": anyPatterns}}
}

func PredicateRule(guard map[string]any, predicate string) map[string]any {
	rule := PatternMatching(Predicate(predicate))
	rule["when"] = []any{guard}
	return rule
}

func Rule(guard map[string]any, sel, operator, value string) map[string]any {
	rule := PatternMatching(When(sel, operator, value))
	rule["when"] = []any{guard}
	return rule
}

// SigningKeyRef names a Secret holding a wristband signing key. Authorino signs
// with the first ref and publishes every ref in the issuer's JWKS. Provisioning
// and rotating the Secrets is the caller's concern; the renderers only list them.
type SigningKeyRef struct {
	Name      string
	Algorithm string
}

// SigningKeyRefs validates keys against the algorithm the caller's API verifies
// and renders them as signingKeyRefs.
func SigningKeyRefs(keys []SigningKeyRef, algorithm string) ([]any, error) {
	if len(keys) == 0 {
		return nil, fmt.Errorf("at least one wristband signing key is required")
	}
	refs := make([]any, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for i, k := range keys {
		if k.Name == "" {
			return nil, fmt.Errorf("wristband signing key %d has an empty name", i)
		}
		// The Secret name is the key's kid in the issuer's JWKS.
		if _, dup := seen[k.Name]; dup {
			return nil, fmt.Errorf("wristband signing key %q is listed twice", k.Name)
		}
		seen[k.Name] = struct{}{}
		if k.Algorithm != algorithm {
			return nil, fmt.Errorf("wristband signing key %q has algorithm %q, want %q", k.Name, k.Algorithm, algorithm)
		}
		refs[i] = map[string]any{"name": k.Name, "algorithm": k.Algorithm}
	}
	return refs, nil
}

// Wristband renders a wristband response item.
func Wristband(issuer string, signingKeyRefs []any, claims map[string]any) map[string]any {
	return map[string]any{"wristband": map[string]any{
		"issuer":         issuer,
		"tokenDuration":  WristbandTokenDuration,
		"signingKeyRefs": signingKeyRefs,
		"customClaims":   claims,
	}}
}

// WristbandIssuer is the issuer URL Authorino serves for the named response
// item of an AuthConfig through its OIDC discovery endpoint.
func WristbandIssuer(instance, namespace, authConfig, responseItem string) string {
	return fmt.Sprintf("https://%s-authorino-oidc.%s.svc:%d/%s/%s/%s",
		instance, namespace, oidcPort, namespace, authConfig, responseItem)
}

// ServiceAccountSubjectPattern matches the usernames of the named
// ServiceAccounts in namespace exactly; an empty list matches no ServiceAccount.
func ServiceAccountSubjectPattern(namespace string, names []string) string {
	prefix := fmt.Sprintf("^system:serviceaccount:%s:", regexp.QuoteMeta(namespace))
	if len(names) == 0 {
		return prefix + "$"
	}
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = regexp.QuoteMeta(n)
	}
	return prefix + "(" + strings.Join(quoted, "|") + ")$"
}

// AuthConfig assembles an AuthConfig object around spec.
func AuthConfig(name, namespace string, labels map[string]string, spec map[string]any) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	obj.SetGroupVersionKind(authConfigGVK)
	obj.SetName(name)
	obj.SetNamespace(namespace)
	obj.SetLabels(labels)
	return obj
}
