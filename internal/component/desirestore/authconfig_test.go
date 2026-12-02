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

//nolint:goconst // Test literals spell out the rendered AuthConfig.
package desirestore_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"

	authorinov1beta3 "github.com/kuadrant/authorino/api/v1beta3"
	authorinocel "github.com/kuadrant/authorino/pkg/expressions/cel"
	"github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	hyperfleetv1alpha1 "github.com/openshift-hyperfleet/hyperfleet-operator/api/v1alpha1"
	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/authorino"
	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/component"
	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/component/desirestore"
)

const testNS = "hyperfleet-system"
const testBaseHost = "desire-store.hub.example.com"

var authConfigGVK = schema.GroupVersionKind{Group: "authorino.kuadrant.io", Version: "v1beta3", Kind: "AuthConfig"}

func testRegistration() hyperfleetv1alpha1.ManagementClusterRegistration {
	return hyperfleetv1alpha1.ManagementClusterRegistration{
		ObjectMeta: metav1.ObjectMeta{Name: "my-registration"},
		Spec: hyperfleetv1alpha1.ManagementClusterRegistrationSpec{
			IssuerURL: "https://ISSUER.example.com/realms/Prod",
			Subject:   "system:serviceaccount:my-ns:my-sa",
			Audience:  "my-audience",
			Partition: "my-partition",
		},
	}
}

func decodeStrict(t *testing.T, obj *unstructured.Unstructured) {
	t.Helper()
	raw, err := json.Marshal(obj.Object)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var decoded authorinov1beta3.AuthConfig
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("strict decode into authorinov1beta3.AuthConfig: %v", err)
	}
}

func fieldAt(t *testing.T, obj *unstructured.Unstructured, path ...string) any {
	t.Helper()
	v, found, err := unstructured.NestedFieldNoCopy(obj.Object, path...)
	if err != nil {
		t.Fatalf("NestedFieldNoCopy %v: %v", path, err)
	}
	if !found {
		t.Fatalf("missing field %v", path)
	}
	return v
}

func stringAt(t *testing.T, obj *unstructured.Unstructured, path ...string) string {
	t.Helper()
	v := fieldAt(t, obj, path...)
	s, ok := v.(string)
	if !ok {
		t.Fatalf("field %v is %T, want string", path, v)
	}
	return s
}

var testKeys = []authorino.SigningKeyRef{{Name: "signing-key-a", Algorithm: desirestore.WristbandAlgorithm}}

type renderFunc func(baseHost string, keys []authorino.SigningKeyRef) (*unstructured.Unstructured, error)

// renderers lists both builders so a check that must hold for each runs over one table.
var renderers = map[string]renderFunc{
	"binding": func(baseHost string, keys []authorino.SigningKeyRef) (*unstructured.Unstructured, error) {
		return desirestore.BindingAuthConfig(testRegistration(), testNS, baseHost, keys)
	},
	"fleet-scoped": func(baseHost string, keys []authorino.SigningKeyRef) (*unstructured.Unstructured, error) {
		return desirestore.FleetScopedAuthConfig(testNS, baseHost, []string{"hub-agent"}, keys)
	},
}

func TestAuthConfig_StrictDecodeAndSigningKeys(t *testing.T) {
	overlap := []authorino.SigningKeyRef{
		{Name: "signing-key-new", Algorithm: "ES256"},
		{Name: "signing-key-old", Algorithm: "ES256"},
	}
	for name, render := range renderers {
		for _, tc := range []struct {
			name string
			keys []authorino.SigningKeyRef
		}{
			{"single key", testKeys},
			{"overlap keeps order", overlap},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				obj, err := render(testBaseHost, tc.keys)
				if err != nil {
					t.Fatalf("render: %v", err)
				}
				decodeStrict(t, obj)

				wristband := fieldAt(t, obj, "spec", "response", "success", "headers", "x-wristband", "wristband").(map[string]any)
				refs := wristband["signingKeyRefs"].([]any)
				if len(refs) != len(tc.keys) {
					t.Fatalf("signingKeyRefs len = %d, want %d", len(refs), len(tc.keys))
				}
				for i, want := range tc.keys {
					got := refs[i].(map[string]any)
					if got["name"] != want.Name || got["algorithm"] != want.Algorithm {
						t.Fatalf("signingKeyRefs[%d] = %v, want %+v", i, got, want)
					}
				}

				// x-wristband is the API's only credential; it is not also
				// emitted as ext_authz dynamic metadata.
				success := fieldAt(t, obj, "spec", "response", "success").(map[string]any)
				if _, ok := success["dynamicMetadata"]; ok {
					t.Fatal("wristband must not be emitted as dynamic metadata")
				}
			})
		}
	}
}

func TestAuthConfig_RejectsInvalidSigningKeys(t *testing.T) {
	for name, render := range renderers {
		for _, tc := range []struct {
			name string
			keys []authorino.SigningKeyRef
			want string
		}{
			{"none", nil, "at least one"},
			{"empty name", []authorino.SigningKeyRef{{Algorithm: "ES256"}}, "empty name"},
			{"wrong algorithm", []authorino.SigningKeyRef{{Name: "k", Algorithm: "RS256"}}, "algorithm"},
			{"duplicate name", []authorino.SigningKeyRef{{Name: "a", Algorithm: "ES256"}, {Name: "a", Algorithm: "ES256"}}, "listed twice"},
			{"valid key followed by a bad one", []authorino.SigningKeyRef{{Name: "a", Algorithm: "ES256"}, {Name: "b"}}, "algorithm"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				_, err := render(testBaseHost, tc.keys)
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("%s error = %v, want it to mention %q", name, err, tc.want)
				}
			})
		}
	}
}

func TestBindingAuthConfig_Content(t *testing.T) {
	reg := testRegistration()
	obj, err := desirestore.BindingAuthConfig(reg, testNS, testBaseHost, testKeys)
	if err != nil {
		t.Fatalf("BindingAuthConfig: %v", err)
	}

	if obj.GetName() != desirestore.BindingName(reg.Name) {
		t.Fatalf("Name = %q, want %q", obj.GetName(), desirestore.BindingName(reg.Name))
	}
	if want := "desire-store-" + reg.Name; obj.GetName() != want {
		t.Fatalf("Name = %q, want %q", obj.GetName(), want)
	}
	if obj.GetNamespace() != testNS {
		t.Fatalf("Namespace = %q, want %q", obj.GetNamespace(), testNS)
	}

	// GVK.
	if obj.GroupVersionKind() != authConfigGVK {
		t.Fatalf("GVK = %v, want %v", obj.GroupVersionKind(), authConfigGVK)
	}

	// Host: partition.baseHost.
	wantHost := fmt.Sprintf("%s.%s", reg.Spec.Partition, testBaseHost)
	hosts := fieldAt(t, obj, "spec", "hosts").([]any)
	if len(hosts) != 1 || hosts[0] != wantHost {
		t.Fatalf("hosts = %v, want [%s]", hosts, wantHost)
	}

	// Labels.
	if obj.GetLabels()[desirestore.LabelKey] != desirestore.LabelBinding {
		t.Fatalf("label %q = %q, want %q", desirestore.LabelKey, obj.GetLabels()[desirestore.LabelKey], desirestore.LabelBinding)
	}
	if obj.GetLabels()[component.LabelManagedBy] != component.ManagedBy {
		t.Fatalf("label %q = %q, want %q", component.LabelManagedBy, obj.GetLabels()[component.LabelManagedBy], component.ManagedBy)
	}

	// JWT authentication: the issuer exactly as registered, audience.
	authKey := reg.Name + "-applier"
	issuerURL := stringAt(t, obj, "spec", "authentication", authKey, "jwt", "issuerUrl")
	issuer := stringAt(t, obj, "spec", "authentication", authKey, "jwt", "issuer")
	if issuerURL != reg.Spec.IssuerURL {
		t.Fatalf("jwt.issuerUrl = %q, want %q", issuerURL, reg.Spec.IssuerURL)
	}
	if issuer != reg.Spec.IssuerURL {
		t.Fatalf("jwt.issuer = %q, want %q", issuer, reg.Spec.IssuerURL)
	}
	audiences := fieldAt(t, obj, "spec", "authentication", authKey, "jwt", "audiences").([]any)
	if len(audiences) != 1 || audiences[0] != reg.Spec.Audience {
		t.Fatalf("jwt.audiences = %v, want [%s]", audiences, reg.Spec.Audience)
	}

	// Authorization: the exact subject, the route shape, the registration's
	// partition and the token lifetime. The predicates need a token or a path to
	// evaluate, so compare the rendered strings; TestAuthConfig_PartitionPath
	// evaluates the path ones. Authorino ANDs the patterns, so their order is
	// not significant.
	wantPatterns := []any{
		map[string]any{"selector": "auth.identity.sub", "operator": "eq", "value": reg.Spec.Subject},
		map[string]any{"predicate": "request.path.matches('^/api/hyperfleet/desire-store/v1/partitions/" +
			"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(/[^.%/][^/]*)*/?$')"},
		map[string]any{"predicate": "request.path.split('/partitions/')[1].split('/')[0] == '" + reg.Spec.Partition + "'"},
		map[string]any{"predicate": "auth.identity.exp - auth.identity.iat <= 3600"},
	}
	gotPatterns := fieldAt(t, obj, "spec", "authorization", reg.Name+"-binding", "patternMatching", "patterns")
	gomega.NewWithT(t).Expect(gotPatterns).To(gomega.ConsistOf(wantPatterns...))

	// Wristband custom claims.
	claims := fieldAt(t, obj, "spec", "response", "success", "headers", "x-wristband", "wristband", "customClaims").(map[string]any)
	if claims["aud"].(map[string]any)["value"] != "desire-store-api" {
		t.Fatalf("customClaims.aud = %v, want desire-store-api", claims["aud"])
	}
	if claims["hf_caller_class"].(map[string]any)["value"] != "remote-applier" {
		t.Fatalf("customClaims.hf_caller_class = %v, want remote-applier", claims["hf_caller_class"])
	}
	if claims["hf_partition"].(map[string]any)["value"] != reg.Spec.Partition {
		t.Fatalf("customClaims.hf_partition = %v, want %q", claims["hf_partition"], reg.Spec.Partition)
	}
	// hf_identity uses auth.identity.sub expression.
	if claims["hf_identity"].(map[string]any)["expression"] != "auth.identity.sub" {
		t.Fatalf("customClaims.hf_identity = %v, want expression auth.identity.sub", claims["hf_identity"])
	}

	// tokenDuration.
	wristband := fieldAt(t, obj, "spec", "response", "success", "headers", "x-wristband", "wristband").(map[string]any)
	if wristband["tokenDuration"] != int64(300) {
		t.Fatalf("tokenDuration = %v (%T), want int64(300)", wristband["tokenDuration"], wristband["tokenDuration"])
	}

	// Issuer.
	if wristband["issuer"] != desirestore.WristbandIssuer(testNS) {
		t.Fatalf("wristband issuer = %q, want %q", wristband["issuer"], desirestore.WristbandIssuer(testNS))
	}
}

func TestFleetScopedAuthConfig_Content(t *testing.T) {
	t.Run("basic fleet content", func(t *testing.T) {
		obj, err := desirestore.FleetScopedAuthConfig(testNS, testBaseHost, []string{"hub-agent", "other-agent"}, testKeys)
		if err != nil {
			t.Fatalf("FleetScopedAuthConfig: %v", err)
		}

		if obj.GetName() != desirestore.FleetScopedAuthConfigName {
			t.Fatalf("Name = %q, want %q", obj.GetName(), desirestore.FleetScopedAuthConfigName)
		}
		if obj.GetNamespace() != testNS {
			t.Fatalf("Namespace = %q, want %q", obj.GetNamespace(), testNS)
		}
		if obj.GroupVersionKind() != authConfigGVK {
			t.Fatalf("GVK = %v, want %v", obj.GroupVersionKind(), authConfigGVK)
		}

		hosts := fieldAt(t, obj, "spec", "hosts").([]any)
		if len(hosts) != 1 || hosts[0] != testBaseHost {
			t.Fatalf("hosts = %v, want [%s]", hosts, testBaseHost)
		}

		if obj.GetLabels()[desirestore.LabelKey] != desirestore.LabelFleetScoped {
			t.Fatalf("label %q = %q, want %q", desirestore.LabelKey, obj.GetLabels()[desirestore.LabelKey], desirestore.LabelFleetScoped)
		}
		if obj.GetLabels()[component.LabelManagedBy] != component.ManagedBy {
			t.Fatalf("label %q = %q, want %q", component.LabelManagedBy, obj.GetLabels()[component.LabelManagedBy], component.ManagedBy)
		}

		// TokenReview audiences.
		audiences := fieldAt(t, obj, "spec", "authentication", "desire-store-fleet", "kubernetesTokenReview", "audiences").([]any)
		if len(audiences) != 1 || audiences[0] != "hyperfleet-desire-store" {
			t.Fatalf("audiences = %v, want [hyperfleet-desire-store]", audiences)
		}

		// Wristband claims.
		claims := fieldAt(t, obj, "spec", "response", "success", "headers", "x-wristband", "wristband", "customClaims").(map[string]any)
		if claims["hf_caller_class"].(map[string]any)["value"] != "fleet-scoped" {
			t.Fatalf("hf_caller_class = %v, want fleet-scoped", claims["hf_caller_class"])
		}
		if claims["aud"].(map[string]any)["value"] != "desire-store-api" {
			t.Fatalf("aud = %v, want desire-store-api", claims["aud"])
		}
		// hf_identity uses selector.
		if claims["hf_identity"].(map[string]any)["selector"] != "auth.identity.user.username" {
			t.Fatalf("hf_identity = %v, want selector auth.identity.user.username", claims["hf_identity"])
		}
		// hf_partition uses expression with partition path.
		if claims["hf_partition"].(map[string]any)["expression"] != "request.path.split('/partitions/')[1].split('/')[0]" {
			t.Fatalf("hf_partition = %v, want partition path expression", claims["hf_partition"])
		}

		wristband := fieldAt(t, obj, "spec", "response", "success", "headers", "x-wristband", "wristband").(map[string]any)
		if wristband["tokenDuration"] != int64(300) {
			t.Fatalf("tokenDuration = %v, want int64(300)", wristband["tokenDuration"])
		}
		if wristband["issuer"] != desirestore.WristbandIssuer(testNS) {
			t.Fatalf("issuer = %q, want %q", wristband["issuer"], desirestore.WristbandIssuer(testNS))
		}

		// Strict decode.
		decodeStrict(t, obj)
	})

	t.Run("empty allowedSubjects produces non-matching pattern", func(t *testing.T) {
		obj, err := desirestore.FleetScopedAuthConfig(testNS, testBaseHost, nil, testKeys)
		if err != nil {
			t.Fatalf("FleetScopedAuthConfig: %v", err)
		}
		pattern := extractSubjectPattern(t, obj)
		want := fmt.Sprintf("^system:serviceaccount:%s:$", regexp.QuoteMeta(testNS))
		if pattern != want {
			t.Fatalf("subject pattern = %q, want %q", pattern, want)
		}
		re := regexp.MustCompile(pattern)
		if re.MatchString("system:serviceaccount:" + testNS + ":any-sa") {
			t.Fatal("empty allowlist pattern should not match any SA")
		}
		if re.MatchString("system:serviceaccount:" + testNS + ":hub-agent") {
			t.Fatal("empty allowlist pattern should not match hub-agent")
		}
		// Verify the pattern string is exactly what the spec requires.
		decodeStrict(t, obj)
	})

	t.Run("non-empty allowlist produces alternation of quoted names", func(t *testing.T) {
		allowed := []string{"hub-agent", "other.agent"}
		obj, err := desirestore.FleetScopedAuthConfig(testNS, testBaseHost, allowed, testKeys)
		if err != nil {
			t.Fatalf("FleetScopedAuthConfig: %v", err)
		}
		pattern := extractSubjectPattern(t, obj)
		quoted := []string{regexp.QuoteMeta("hub-agent"), regexp.QuoteMeta("other.agent")}
		want := fmt.Sprintf("^system:serviceaccount:%s:(%s)$", regexp.QuoteMeta(testNS), strings.Join(quoted, "|"))
		if pattern != want {
			t.Fatalf("subject pattern = %q, want %q", pattern, want)
		}
		re := regexp.MustCompile(pattern)
		if !re.MatchString("system:serviceaccount:" + testNS + ":hub-agent") {
			t.Fatal("pattern should match hub-agent")
		}
		if !re.MatchString("system:serviceaccount:" + testNS + ":other.agent") {
			t.Fatal("pattern should match other.agent")
		}
		if re.MatchString("system:serviceaccount:" + testNS + ":otherXagent") {
			t.Fatal("pattern should not match otherXagent (dot is quoted)")
		}
		if re.MatchString("system:serviceaccount:" + testNS + ":unknown") {
			t.Fatal("pattern should not match unknown")
		}
		decodeStrict(t, obj)
	})
}

func extractSubjectPattern(t *testing.T, obj *unstructured.Unstructured) string {
	t.Helper()
	patterns := fieldAt(t, obj, "spec", "authorization", "allow-hub-callers", "patternMatching", "patterns").([]any)
	if len(patterns) != 1 {
		t.Fatalf("patterns len = %d, want 1", len(patterns))
	}
	m := patterns[0].(map[string]any)
	if m["selector"] != "auth.identity.user.username" {
		t.Fatalf("selector = %q, want auth.identity.user.username", m["selector"])
	}
	if m["operator"] != "matches" {
		t.Fatalf("operator = %q, want matches", m["operator"])
	}
	return m["value"].(string)
}

func TestAuthConfig_Deterministic(t *testing.T) {
	for name, render := range renderers {
		t.Run(name, func(t *testing.T) {
			first, err := render(testBaseHost, testKeys)
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			for range 5 {
				got, err := render(testBaseHost, testKeys)
				if err != nil {
					t.Fatalf("render: %v", err)
				}
				if !reflect.DeepEqual(got.Object, first.Object) {
					t.Fatal("rendering twice produced different objects")
				}
			}
		})
	}
}

func TestAuthConfig_Labels(t *testing.T) {
	reg := testRegistration()
	binding, err := desirestore.BindingAuthConfig(reg, testNS, testBaseHost, testKeys)
	if err != nil {
		t.Fatalf("BindingAuthConfig: %v", err)
	}
	fleet, err := desirestore.FleetScopedAuthConfig(testNS, testBaseHost, nil, testKeys)
	if err != nil {
		t.Fatalf("FleetScopedAuthConfig: %v", err)
	}

	// Both carry DesireStore managed-by and name/component.
	for _, obj := range []*unstructured.Unstructured{binding, fleet} {
		labels := obj.GetLabels()
		if labels[component.LabelManagedBy] != component.ManagedBy {
			t.Fatalf("%s: managed-by = %q, want %q", obj.GetName(), labels[component.LabelManagedBy], component.ManagedBy)
		}
		if labels[component.LabelName] != "desire-store" {
			t.Fatalf("%s: name label = %q, want desire-store", obj.GetName(), labels[component.LabelName])
		}
	}
}

func TestWristbandIssuer(t *testing.T) {
	got := desirestore.WristbandIssuer("my-ns")
	want := "https://authorino-ds-authorino-oidc.my-ns.svc:8083/my-ns/desire-store-fleet-scoped/x-wristband"
	if got != want {
		t.Fatalf("WristbandIssuer = %q, want %q", got, want)
	}
}

func TestBindingName(t *testing.T) {
	if got := desirestore.BindingName("my-reg"); got != "desire-store-my-reg" {
		t.Fatalf("BindingName = %q, want desire-store-my-reg", got)
	}
}

func TestAuthConfig_RequiresBaseHost(t *testing.T) {
	for name, render := range renderers {
		t.Run(name, func(t *testing.T) {
			obj, err := render("", testKeys)
			if err == nil || !strings.Contains(err.Error(), "baseHost") {
				t.Fatalf("render error = %v, want it to mention baseHost", err)
			}
			if obj != nil {
				t.Fatal("rendered object must be nil on error")
			}
		})
	}
}

// TestAuthConfig_PartitionPath evaluates the rendered path checks with
// Authorino's own CEL: only a well-formed Desire Store route passes, and the
// partition the wristband carries is the one in that route.
func TestAuthConfig_PartitionPath(t *testing.T) {
	const route = "/api/hyperfleet/desire-store/v1/partitions/"
	tests := []struct {
		path          string
		wantPartition string // empty: the path must be rejected
	}{
		{route + "mc-01", "mc-01"},
		{route + "mc-01/desires", "mc-01"},
		{route + "mc-01/desires/apply:apps:deployments:ns:name", "mc-01"},
		{route + "mc-01/desires?type=apply&cursor=/partitions/other", "mc-01"},
		{route + "mc-01/desires/partitions/other", "mc-01"},
		{route + "mc-01/desires/x%2f..%2f..%2fother", "mc-01"},
		{route + "mc-01/desires/apply%3Aapps%3Adeployments%3Ans%3Aname", "mc-01"},
		{route + strings.Repeat("a", 63) + "/desires", strings.Repeat("a", 63)},
		{route + strings.Repeat("a", 64) + "/desires", ""},
		{"/x/partitions/mc-01/desires", ""},
		{"/api/hyperfleet/desire-store/v2/partitions/mc-01/desires", ""},
		{"/partitions/mc-01", ""},
		{route, ""},
		{route + "MC-01/desires", ""},
		{route + "-mc/desires", ""},
		{route + "mc-01/../other/desires", ""},
		{route + "mc-01/%2e%2e/desires", ""},
		{route + "mc-01//desires", ""},
	}
	reg := testRegistration()
	reg.Spec.Partition = "mc-01"
	binding, err := desirestore.BindingAuthConfig(reg, testNS, testBaseHost, testKeys)
	if err != nil {
		t.Fatalf("BindingAuthConfig: %v", err)
	}
	fleet, err := desirestore.FleetScopedAuthConfig(testNS, testBaseHost, nil, testKeys)
	if err != nil {
		t.Fatalf("FleetScopedAuthConfig: %v", err)
	}

	eval := func(expr, path string) any {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"request": map[string]any{"path": path}})
		e, err := authorinocel.NewExpression(expr)
		if err != nil {
			t.Fatalf("NewExpression(%q): %v", expr, err)
		}
		got, err := e.ResolveFor(string(raw))
		if err != nil {
			return err
		}
		return got
	}
	predicates := func(obj *unstructured.Unstructured, rule string) (out []string) {
		for _, p := range fieldAt(t, obj, "spec", "authorization", rule, "patternMatching", "patterns").([]any) {
			// Identity-dependent predicates (token lifetime) need a token; only
			// the path checks are evaluated here.
			if expr, ok := p.(map[string]any)["predicate"].(string); ok && !strings.Contains(expr, "auth.identity") {
				out = append(out, expr)
			}
		}
		return out
	}
	allow := func(exprs []string, path string) bool {
		for _, expr := range exprs {
			if eval(expr, path) != true {
				return false
			}
		}
		return true
	}
	bindingPredicates := predicates(binding, reg.Name+"-binding")
	fleetPredicates := predicates(fleet, "require-partition-path")
	fleetPartition := fieldAt(t, fleet, "spec", "response", "success", "headers", "x-wristband", "wristband",
		"customClaims", "hf_partition", "expression").(string)

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			if got, want := allow(fleetPredicates, tt.path), tt.wantPartition != ""; got != want {
				t.Fatalf("fleet-scoped admits path = %v, want %v", got, want)
			}
			if tt.wantPartition != "" {
				if got := eval(fleetPartition, tt.path); got != tt.wantPartition {
					t.Fatalf("hf_partition = %v, want %q", got, tt.wantPartition)
				}
			}
			if got, want := allow(bindingPredicates, tt.path), tt.wantPartition == "mc-01"; got != want {
				t.Fatalf("binding for mc-01 admits path = %v, want %v", got, want)
			}
		})
	}
	if allow(bindingPredicates, route+"mc-02/desires") {
		t.Fatal("binding for mc-01 admits a path in partition mc-02")
	}
}

// The partition is compared inside a CEL predicate, so a value that is not a
// DNS label must never reach it.
func TestBindingAuthConfig_RejectsInvalidPartition(t *testing.T) {
	for _, partition := range []string{"", "MC-01", "mc_01", "mc.01", "-mc", "mc-", "mc' || true || '", strings.Repeat("a", 64)} {
		t.Run(partition, func(t *testing.T) {
			reg := testRegistration()
			reg.Spec.Partition = partition
			obj, err := desirestore.BindingAuthConfig(reg, testNS, testBaseHost, testKeys)
			if err == nil || !strings.Contains(err.Error(), "partition") {
				t.Fatalf("BindingAuthConfig error = %v, want it to reject the partition", err)
			}
			if obj != nil {
				t.Fatal("rendered object must be nil on error")
			}
		})
	}
}

// A registration named "fleet-scoped" would render over the fleet-scoped AuthConfig.
func TestBindingAuthConfig_RejectsFleetScopedNameCollision(t *testing.T) {
	reg := testRegistration()
	reg.Name = "fleet-scoped"
	obj, err := desirestore.BindingAuthConfig(reg, testNS, testBaseHost, testKeys)
	if err == nil || !strings.Contains(err.Error(), "fleet-scoped") {
		t.Fatalf("BindingAuthConfig error = %v, want a fleet-scoped name collision", err)
	}
	if obj != nil {
		t.Fatal("rendered object must be nil on error")
	}
}
