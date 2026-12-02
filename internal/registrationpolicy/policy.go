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

// Package registrationpolicy keeps the admission policy that rejects a
// ManagementClusterRegistration whose issuer or partition another registration
// already binds.
//
// CRD validation sees one record at a time, and OLM v1 has no webhooks
// (ADR-0019). An OLM registry+v1 bundle cannot carry a
// ValidatingAdmissionPolicy, so the operator creates the policy at runtime.
package registrationpolicy

import (
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	hyperfleetv1alpha1 "github.com/openshift-hyperfleet/hyperfleet-operator/api/v1alpha1"
)

const (
	// Name is the name of both the policy and its binding.
	Name = "hyperfleet-operator-managementclusterregistration-uniqueness"
	// CRDName is the registration CRD that owns the policy and binding, so they
	// are garbage-collected with it.
	CRDName = "managementclusterregistrations.hyperfleet.redhat.com"

	registrationResource = "managementclusterregistrations"
	registrationKind     = "ManagementClusterRegistration"

	// A record is compared with every registration, itself included, so the rules
	// first accept the comparison of a record with its own stored copy.
	issuerExpression = "params.metadata.name == object.metadata.name || " +
		"params.spec.issuerURL != object.spec.issuerURL"
	issuerMessage = "'issuerURL ' + object.spec.issuerURL + ' is already bound by registration ' + " +
		"params.metadata.name"

	partitionExpression = "params.metadata.name == object.metadata.name || " +
		"params.spec.partition != object.spec.partition"
	partitionMessage = "'partition ' + object.spec.partition + ' is already bound by registration ' + " +
		"params.metadata.name"

	// A terminating record must be able to drop its finalizers even when it
	// shares a value with another record, or its deletion never finishes. An
	// update that also changes the spec is still checked.
	skipTerminatingName       = "skip-terminating-without-spec-change"
	skipTerminatingExpression = "!(request.operation == 'UPDATE' && " +
		"has(object.metadata.deletionTimestamp) && object.spec == oldObject.spec)"
)

// Policy renders the policy. The binding supplies every registration as a
// param, and each validation runs once per param.
func Policy() *admissionregistrationv1.ValidatingAdmissionPolicy {
	return &admissionregistrationv1.ValidatingAdmissionPolicy{
		TypeMeta: metav1.TypeMeta{
			APIVersion: admissionregistrationv1.SchemeGroupVersion.String(),
			Kind:       "ValidatingAdmissionPolicy",
		},
		ObjectMeta: metav1.ObjectMeta{Name: Name},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: ptr.To(admissionregistrationv1.Fail),
			ParamKind: &admissionregistrationv1.ParamKind{
				APIVersion: hyperfleetv1alpha1.GroupVersion.String(),
				Kind:       registrationKind,
			},
			MatchConstraints: &admissionregistrationv1.MatchResources{
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionregistrationv1.RuleWithOperations{
						Operations: []admissionregistrationv1.OperationType{
							admissionregistrationv1.Create,
							admissionregistrationv1.Update,
						},
						Rule: admissionregistrationv1.Rule{
							APIGroups:   []string{hyperfleetv1alpha1.GroupVersion.Group},
							APIVersions: []string{"*"},
							Resources:   []string{registrationResource},
						},
					},
				}},
			},
			MatchConditions: []admissionregistrationv1.MatchCondition{{
				Name:       skipTerminatingName,
				Expression: skipTerminatingExpression,
			}},
			Validations: []admissionregistrationv1.Validation{
				{
					Expression:        issuerExpression,
					MessageExpression: issuerMessage,
					Reason:            ptr.To(metav1.StatusReasonInvalid),
				},
				{
					Expression:        partitionExpression,
					MessageExpression: partitionMessage,
					Reason:            ptr.To(metav1.StatusReasonInvalid),
				},
			},
		},
	}
}

// Binding renders the binding that passes every registration to the policy as
// a param. When no registration exists, the write is allowed.
func Binding() *admissionregistrationv1.ValidatingAdmissionPolicyBinding {
	return &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		TypeMeta: metav1.TypeMeta{
			APIVersion: admissionregistrationv1.SchemeGroupVersion.String(),
			Kind:       "ValidatingAdmissionPolicyBinding",
		},
		ObjectMeta: metav1.ObjectMeta{Name: Name},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: Name,
			ParamRef: &admissionregistrationv1.ParamRef{
				Selector:                &metav1.LabelSelector{},
				ParameterNotFoundAction: ptr.To(admissionregistrationv1.AllowAction),
			},
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}
}

// CacheByObject limits the manager cache to the one CRD, policy and binding
// this package reads. The RBAC markers in controller.go grant no wider access.
func CacheByObject() map[client.Object]cache.ByObject {
	only := func(name string) cache.ByObject {
		return cache.ByObject{Field: fields.OneTermEqualSelector("metadata.name", name)}
	}
	return map[client.Object]cache.ByObject{
		&apiextensionsv1.CustomResourceDefinition{}:                 only(CRDName),
		&admissionregistrationv1.ValidatingAdmissionPolicy{}:        only(Name),
		&admissionregistrationv1.ValidatingAdmissionPolicyBinding{}: only(Name),
	}
}
