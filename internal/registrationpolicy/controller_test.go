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
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperfleetv1alpha1 "github.com/openshift-hyperfleet/hyperfleet-operator/api/v1alpha1"
)

const (
	issuerOwner     = "issuer-owner"
	ownerIssuer     = "https://issuer.one.example.com"
	ownerPartition  = "p-one"
	issuerDuplicate = "issuer-dup"
	partitionDup    = "partition-dup"
	partitionMover  = "partition-mover"
)

// expectInvalid requires a 422 Invalid response that carries the policy
// message, so a timeout, a conflict or a forbidden error cannot satisfy it.
func expectInvalid(err error, message string) {
	GinkgoHelper()
	Expect(err).To(HaveOccurred())
	Expect(apierrors.IsInvalid(err)).To(BeTrue(), "want Invalid, got %v", err)
	Expect(err.Error()).To(ContainSubstring(message))
}

// A new policy takes effect asynchronously, so retrying the real assertions
// could create a record they expect to be rejected. The probe waits for
// enforcement once, then removes its records.
func waitForEnforcement() {
	GinkgoHelper()
	Eventually(func() error {
		return k8sClient.Get(ctx, client.ObjectKey{Name: Name}, &admissionregistrationv1.ValidatingAdmissionPolicyBinding{})
	}, probeTimeout, probePollEvery).Should(Succeed())

	const probeIssuer = "https://issuer.probe.example.com"
	Expect(k8sClient.Create(ctx, registration("probe-1", probeIssuer, "probe"))).To(Succeed())
	DeferCleanup(func() { deleteRegistration("probe-1") })
	Eventually(func() error {
		err := k8sClient.Create(ctx, registration("probe-2", "https://issuer.probe-2.example.com", "probe"))
		if err == nil {
			deleteRegistration("probe-2")
			return fmt.Errorf("the policy does not reject a duplicate partition yet")
		}
		if !apierrors.IsInvalid(err) {
			return err
		}
		return nil
	}, probeTimeout, probePollEvery).Should(Succeed())
	deleteRegistration("probe-1")
}

var _ = Describe("Registration uniqueness policy", Ordered, func() {
	BeforeAll(func() {
		waitForEnforcement()
		Expect(k8sClient.Create(ctx, registration(issuerOwner, ownerIssuer, ownerPartition))).To(Succeed())
		DeferCleanup(func() {
			names := []string{issuerOwner, issuerDuplicate, partitionDup, partitionMover, "distinct", legacyOwner, legacyHeld}
			for _, name := range names {
				deleteRegistration(name)
			}
		})
	})

	It("owns the policy and binding through the registration CRD", func() {
		crd := &apiextensionsv1.CustomResourceDefinition{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: CRDName}, crd)).To(Succeed())

		policy := &admissionregistrationv1.ValidatingAdmissionPolicy{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: Name}, policy)).To(Succeed())
		binding := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: Name}, binding)).To(Succeed())

		for _, obj := range []client.Object{policy, binding} {
			owner := metav1.GetControllerOf(obj)
			Expect(owner).NotTo(BeNil(), "%T has no controller owner", obj)
			Expect(owner.Kind).To(Equal("CustomResourceDefinition"))
			Expect(owner.Name).To(Equal(CRDName))
			Expect(owner.UID).To(Equal(crd.UID))
			Expect(owner.BlockOwnerDeletion).To(HaveValue(BeTrue()))
		}
		Expect(policy.Spec.FailurePolicy).To(HaveValue(Equal(admissionregistrationv1.Fail)))
		Expect(policy.Spec.MatchConditions).To(Equal(Policy().Spec.MatchConditions))
		Expect(policy.Spec.Validations).To(Equal(Policy().Spec.Validations))
	})

	It("rejects a registration that reuses another registration's issuer", func() {
		err := k8sClient.Create(ctx, registration(issuerDuplicate, ownerIssuer, "p-two"))
		expectInvalid(err, "issuerURL https://issuer.one.example.com is already bound by registration issuer-owner")
	})

	It("rejects a different issuer claiming an already bound partition on create", func() {
		err := k8sClient.Create(ctx, registration(partitionDup, "https://issuer.three.example.com", ownerPartition))
		expectInvalid(err, "partition p-one is already bound by registration issuer-owner")
	})

	It("rejects moving a registration onto an already bound partition on update", func() {
		mover := registration(partitionMover, "https://issuer.four.example.com", "p-four")
		Expect(k8sClient.Create(ctx, mover)).To(Succeed())

		mover.Spec.Partition = ownerPartition
		expectInvalid(k8sClient.Update(ctx, mover),
			"partition p-one is already bound by registration issuer-owner")

		stored := &hyperfleetv1alpha1.ManagementClusterRegistration{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(mover), stored)).To(Succeed())
		Expect(stored.Spec.Partition).To(Equal("p-four"))
	})

	It("rejects moving a registration onto another registration's issuer on update", func() {
		stored := &hyperfleetv1alpha1.ManagementClusterRegistration{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: partitionMover}, stored)).To(Succeed())
		stored.Spec.IssuerURL = ownerIssuer
		expectInvalid(k8sClient.Update(ctx, stored),
			"issuerURL https://issuer.one.example.com is already bound by registration issuer-owner")
	})

	It("allows a registration to change its own fields and a distinct registration", func() {
		owner := &hyperfleetv1alpha1.ManagementClusterRegistration{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: issuerOwner}, owner)).To(Succeed())
		owner.Spec.Audience = "updated-audience"
		Expect(k8sClient.Update(ctx, owner)).To(Succeed())

		Expect(k8sClient.Create(ctx, registration("distinct", "https://issuer.five.example.com", "p-five"))).To(Succeed())
	})

	It("lets a terminating duplicate drop its finalizer but not change its spec", func() {
		const legacyTaken = "partition p-legacy is already bound by registration legacy-owner"
		held := &hyperfleetv1alpha1.ManagementClusterRegistration{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: legacyHeld}, held)).To(Succeed())
		held.Labels = map[string]string{"touched": "true"}
		expectInvalid(k8sClient.Update(ctx, held), legacyTaken)

		Expect(k8sClient.Delete(ctx, held)).To(Succeed())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: legacyHeld}, held)).To(Succeed())
		Expect(held.DeletionTimestamp).NotTo(BeNil())

		moved := held.DeepCopy()
		moved.Spec.IssuerURL = ownerIssuer
		// Both records conflict with it now, so either message can come first.
		expectInvalid(k8sClient.Update(ctx, moved), "is already bound by registration")

		held.Finalizers = nil
		Expect(k8sClient.Update(ctx, held)).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Name: legacyHeld}, held))
		}, probeTimeout, probePollEvery).Should(BeTrue())
	})

	It("restores a deleted binding and an edited policy", func() {
		binding := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: Name}, binding)).To(Succeed())
		oldUID := binding.UID
		Expect(k8sClient.Delete(ctx, binding)).To(Succeed())
		Eventually(func(g Gomega) {
			restored := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: Name}, restored)).To(Succeed())
			g.Expect(restored.UID).NotTo(Equal(oldUID))
			g.Expect(restored.Spec.PolicyName).To(Equal(Binding().Spec.PolicyName))
			g.Expect(restored.Spec.ParamRef).To(Equal(Binding().Spec.ParamRef))
			g.Expect(restored.Spec.ValidationActions).To(Equal(Binding().Spec.ValidationActions))
		}, probeTimeout, probePollEvery).Should(Succeed())

		policy := &admissionregistrationv1.ValidatingAdmissionPolicy{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: Name}, policy)).To(Succeed())
		policy.Spec.Validations[0].Expression = "true"
		Expect(k8sClient.Update(ctx, policy)).To(Succeed())
		Eventually(func(g Gomega) {
			restored := &admissionregistrationv1.ValidatingAdmissionPolicy{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKey{Name: Name}, restored)).To(Succeed())
			g.Expect(restored.Spec.Validations).To(Equal(Policy().Spec.Validations))
		}, probeTimeout, probePollEvery).Should(Succeed())
	})
})
