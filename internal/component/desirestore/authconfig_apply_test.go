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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/apply"
	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/component/desirestore"
)

// TestAuthConfig_AcceptedByAuthorinoCRD applies the rendered AuthConfigs by
// server-side apply to a real API server with Authorino's CRD installed, which
// enforces the full schema including CEL rules that the in-process strict
// decode cannot. make test supplies the envtest assets.
func TestAuthConfig_AcceptedByAuthorinoCRD(t *testing.T) {
	assets := os.Getenv("KUBEBUILDER_ASSETS")
	if assets == "" {
		t.Skip("requires envtest assets; run make test")
	}

	// The CRD ships inside the Authorino module the tests already import.
	dir, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/kuadrant/authorino").Output()
	if err != nil {
		t.Fatalf("go list authorino: %v", err)
	}
	crd := filepath.Join(strings.TrimSpace(string(dir)), "install", "crd", "authorino.kuadrant.io_authconfigs.yaml")

	env := &envtest.Environment{
		BinaryAssetsDirectory: assets,
		UseExistingCluster:    ptr.To(false),
		CRDInstallOptions:     envtest.CRDInstallOptions{Paths: []string{crd}, ErrorIfPathMissing: true},
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("start envtest: %v", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Errorf("stop envtest: %v", err)
		}
	})

	s := runtime.NewScheme()
	if err := scheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: s})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNS}}); err != nil {
		t.Fatal(err)
	}

	applyObj := func(obj *unstructured.Unstructured) error {
		return c.Apply(t.Context(), client.ApplyConfigurationFromUnstructured(obj.DeepCopy()),
			client.FieldOwner(apply.FieldManager), client.ForceOwnership)
	}
	binding, err := desirestore.BindingAuthConfig(testRegistration(), testNS, testBaseHost, testKeys)
	if err != nil {
		t.Fatal(err)
	}
	fleet, err := desirestore.FleetScopedAuthConfig(testNS, testBaseHost, []string{"hub-agent"}, testKeys)
	if err != nil {
		t.Fatal(err)
	}

	for _, obj := range []*unstructured.Unstructured{binding, fleet} {
		t.Run(obj.GetName(), func(t *testing.T) {
			if err := applyObj(obj); err != nil {
				t.Fatalf("apply: %v", err)
			}
			live := &unstructured.Unstructured{}
			live.SetGroupVersionKind(obj.GroupVersionKind())
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), live); err != nil {
				t.Fatal(err)
			}

			// A re-apply must be a no-op: anything the API server rewrites
			// (nulls, defaults) would bump resourceVersion on every reconcile.
			if err := applyObj(obj); err != nil {
				t.Fatalf("re-apply: %v", err)
			}
			again := live.DeepCopy()
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(obj), again); err != nil {
				t.Fatal(err)
			}
			if again.GetResourceVersion() != live.GetResourceVersion() {
				t.Fatalf("re-apply changed resourceVersion %s -> %s", live.GetResourceVersion(), again.GetResourceVersion())
			}
		})
	}

	t.Run("a field unknown to the CRD is rejected, not pruned", func(t *testing.T) {
		bad := binding.DeepCopy()
		bad.SetName("desire-store-bad")
		if err := unstructured.SetNestedField(bad.Object, "x", "spec", "authentication", "my-registration-applier", "jwt", "issuerFromTheFuture"); err != nil {
			t.Fatal(err)
		}
		if err := applyObj(bad); err == nil || !strings.Contains(err.Error(), "field not declared in schema") {
			t.Fatalf("apply error = %v, want field not declared in schema", err)
		}
	})
}
