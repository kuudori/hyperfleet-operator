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

package registrationpolicy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	rbacv1 "k8s.io/api/rbac/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/yaml"

	hyperfleetv1alpha1 "github.com/openshift-hyperfleet/hyperfleet-operator/api/v1alpha1"
)

const (
	managerUser    = "system:serviceaccount:hyperfleet-system:hyperfleet-operator-controller-manager"
	probeTimeout   = 30 * time.Second
	probePollEvery = 100 * time.Millisecond

	// legacyOwner and legacyHeld share a partition because they are written
	// before the policy exists. legacyHeld carries testFinalizer, so deleting it
	// leaves it terminating until the finalizer is removed.
	legacyOwner     = "legacy-owner"
	legacyHeld      = "legacy-held"
	legacyPartition = "p-legacy"
	testFinalizer   = "test.hyperfleet.redhat.com/hold"
)

var (
	ctx        context.Context
	cancel     context.CancelFunc
	testEnv    *envtest.Environment
	k8sClient  client.Client
	testScheme = runtime.NewScheme()
)

func TestRegistrationPolicy(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Registration Policy Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))
	ctx, cancel = context.WithCancel(context.TODO())

	Expect(clientgoscheme.AddToScheme(testScheme)).To(Succeed())
	Expect(apiextensionsv1.AddToScheme(testScheme)).To(Succeed())
	Expect(hyperfleetv1alpha1.AddToScheme(testScheme)).To(Succeed())

	By("bootstrapping a test environment that enforces owner-reference permissions as OpenShift does")
	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	if dir := firstEnvTestBinaryDir(); dir != "" {
		testEnv.BinaryAssetsDirectory = dir
	}
	testEnv.ControlPlane.GetAPIServer().Configure().
		Append("enable-admission-plugins", "OwnerReferencesPermissionEnforcement")
	cfg, err := testEnv.Start()
	Expect(err).NotTo(HaveOccurred())

	k8sClient, err = client.New(cfg, client.Options{Scheme: testScheme})
	Expect(err).NotTo(HaveOccurred())

	By("granting the generated manager ClusterRole to the operator identity")
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "rbac", "role.yaml"))
	Expect(err).NotTo(HaveOccurred())
	clusterRoleDocument, _, _ := strings.Cut(string(data), "\n---\n")
	role := &rbacv1.ClusterRole{}
	Expect(yaml.UnmarshalStrict([]byte(clusterRoleDocument), role)).To(Succeed())
	Expect(role.Kind).To(Equal("ClusterRole"))
	Expect(k8sClient.Create(ctx, role)).To(Succeed())
	Expect(k8sClient.Create(ctx, &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "registration-policy-test-manager"},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: role.Name},
		Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "User", Name: managerUser}},
	})).To(Succeed())

	By("writing two registrations that share a partition before the policy exists")
	Expect(k8sClient.Create(ctx, registration(legacyOwner, "https://issuer.legacy-a.example.com", legacyPartition))).To(Succeed())
	held := registration(legacyHeld, "https://issuer.legacy-b.example.com", legacyPartition)
	held.Finalizers = []string{testFinalizer}
	Expect(k8sClient.Create(ctx, held)).To(Succeed())

	By("running the reconciler as that identity")
	managerConfig := rest.CopyConfig(cfg)
	managerConfig.Impersonate = rest.ImpersonationConfig{UserName: managerUser}
	mgr, err := ctrl.NewManager(managerConfig, ctrl.Options{
		Scheme:  testScheme,
		Metrics: metricsserver.Options{BindAddress: "0"},
		Cache:   cache.Options{ByObject: CacheByObject()},
	})
	Expect(err).NotTo(HaveOccurred())
	Expect((&Reconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme()}).SetupWithManager(mgr)).To(Succeed())
	go func() {
		defer GinkgoRecover()
		Expect(mgr.Start(ctx)).To(Succeed())
	}()
})

var _ = AfterSuite(func() {
	cancel()
	Expect(testEnv.Stop()).To(Succeed())
})

func firstEnvTestBinaryDir() string {
	basePath := filepath.Join("..", "..", "bin", "k8s")
	entries, err := os.ReadDir(basePath)
	if err != nil {
		logf.Log.Error(err, "Failed to read directory", "path", basePath)
		return ""
	}
	for _, entry := range entries {
		if entry.IsDir() {
			return filepath.Join(basePath, entry.Name())
		}
	}
	return ""
}

func registration(name, issuer, partition string) *hyperfleetv1alpha1.ManagementClusterRegistration {
	return &hyperfleetv1alpha1.ManagementClusterRegistration{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: hyperfleetv1alpha1.ManagementClusterRegistrationSpec{
			IssuerURL: issuer,
			Subject:   "system:serviceaccount:hyperfleet:applier",
			Audience:  "hyperfleet-desire-store",
			Partition: partition,
		},
	}
}

func deleteRegistration(name string) {
	GinkgoHelper()
	obj := &hyperfleetv1alpha1.ManagementClusterRegistration{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj); err == nil && len(obj.Finalizers) > 0 {
		obj.Finalizers = nil
		Expect(k8sClient.Update(ctx, obj)).To(Succeed())
	}
	if err := k8sClient.Delete(ctx, obj); err != nil && !apierrors.IsNotFound(err) {
		Expect(err).NotTo(HaveOccurred())
	}
	Eventually(func() bool {
		return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj))
	}, probeTimeout, probePollEvery).Should(BeTrue())
}
