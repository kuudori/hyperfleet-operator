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
	"testing"

	. "github.com/onsi/gomega"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestPolicyRendersTheUniquenessRules(t *testing.T) {
	g := NewWithT(t)
	policy := Policy()

	g.Expect(policy.APIVersion).To(Equal("admissionregistration.k8s.io/v1"))
	g.Expect(policy.Kind).To(Equal("ValidatingAdmissionPolicy"))
	g.Expect(policy.Name).To(Equal(Name))
	g.Expect(policy.Spec.FailurePolicy).To(HaveValue(Equal(admissionregistrationv1.Fail)))
	g.Expect(policy.Spec.ParamKind).To(HaveValue(Equal(admissionregistrationv1.ParamKind{
		APIVersion: "hyperfleet.redhat.com/v1alpha1",
		Kind:       "ManagementClusterRegistration",
	})))

	g.Expect(policy.Spec.MatchConstraints).NotTo(BeNil())
	g.Expect(policy.Spec.MatchConstraints.ResourceRules).To(HaveLen(1))
	rule := policy.Spec.MatchConstraints.ResourceRules[0].RuleWithOperations
	g.Expect(rule.Operations).To(ConsistOf(admissionregistrationv1.Create, admissionregistrationv1.Update))
	g.Expect(rule.APIGroups).To(Equal([]string{"hyperfleet.redhat.com"}))
	g.Expect(rule.APIVersions).To(Equal([]string{"*"}))
	g.Expect(rule.Resources).To(Equal([]string{"managementclusterregistrations"}))

	g.Expect(policy.Spec.MatchConditions).To(Equal([]admissionregistrationv1.MatchCondition{{
		Name:       "skip-terminating-without-spec-change",
		Expression: "!(request.operation == 'UPDATE' && has(object.metadata.deletionTimestamp) && object.spec == oldObject.spec)",
	}}))

	g.Expect(policy.Spec.Validations).To(HaveLen(2))
	for _, validation := range policy.Spec.Validations {
		g.Expect(validation.Reason).To(HaveValue(Equal(metav1.StatusReasonInvalid)))
		g.Expect(validation.Expression).To(HavePrefix("params.metadata.name == object.metadata.name || "))
	}
	g.Expect(policy.Spec.Validations[0].Expression).To(ContainSubstring("params.spec.issuerURL != object.spec.issuerURL"))
	g.Expect(policy.Spec.Validations[0].MessageExpression).To(ContainSubstring("'issuerURL '"))
	g.Expect(policy.Spec.Validations[1].Expression).To(ContainSubstring("params.spec.partition != object.spec.partition"))
	g.Expect(policy.Spec.Validations[1].MessageExpression).To(ContainSubstring("'partition '"))
}

func TestBindingEvaluatesAgainstEveryRegistration(t *testing.T) {
	g := NewWithT(t)
	binding := Binding()

	g.Expect(binding.APIVersion).To(Equal("admissionregistration.k8s.io/v1"))
	g.Expect(binding.Kind).To(Equal("ValidatingAdmissionPolicyBinding"))
	g.Expect(binding.Name).To(Equal(Name))
	g.Expect(binding.Spec.PolicyName).To(Equal(Name))
	g.Expect(binding.Spec.ValidationActions).To(Equal([]admissionregistrationv1.ValidationAction{
		admissionregistrationv1.Deny,
	}))
	g.Expect(binding.Spec.ParamRef).NotTo(BeNil())
	g.Expect(binding.Spec.ParamRef.Name).To(BeEmpty())
	g.Expect(binding.Spec.ParamRef.Selector).To(HaveValue(Equal(metav1.LabelSelector{})))
	g.Expect(binding.Spec.ParamRef.ParameterNotFoundAction).To(HaveValue(Equal(admissionregistrationv1.AllowAction)))
}

func TestRenderingIsDeterministic(t *testing.T) {
	g := NewWithT(t)

	g.Expect(Policy()).To(Equal(Policy()))
	g.Expect(Binding()).To(Equal(Binding()))
}

func TestCacheByObjectSelectsOnlyTheNamedObjects(t *testing.T) {
	g := NewWithT(t)
	byObject := CacheByObject()

	g.Expect(byObject).To(HaveLen(3))
	selectors := map[string]string{}
	for object, config := range byObject {
		g.Expect(config.Field).NotTo(BeNil())
		selectors[fmt.Sprintf("%T", object)] = config.Field.String()
	}
	g.Expect(selectors).To(Equal(map[string]string{
		"*v1.CustomResourceDefinition":         "metadata.name=" + CRDName,
		"*v1.ValidatingAdmissionPolicy":        "metadata.name=" + Name,
		"*v1.ValidatingAdmissionPolicyBinding": "metadata.name=" + Name,
	}))
}
