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
	"fmt"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/apply"
)

// Kubernetes cannot limit create by name, so create is granted on its own.
// Every other verb is limited to the one name; CacheByObject lists and watches
// with a matching field selector. The API server requires the writer to read
// the param kind: get to create the policy, list to create the binding.
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies;validatingadmissionpolicybindings,verbs=create
// +kubebuilder:rbac:groups=admissionregistration.k8s.io,resources=validatingadmissionpolicies;validatingadmissionpolicybindings,resourceNames=hyperfleet-operator-managementclusterregistration-uniqueness,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=hyperfleet.redhat.com,resources=managementclusterregistrations,verbs=get;list
// The CRD owns the policy and binding. The finalizers grant lets the manager
// set blockOwnerDeletion where the OwnerReferencesPermissionEnforcement
// admission plugin runs (OpenShift).
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,resourceNames=managementclusterregistrations.hyperfleet.redhat.com,verbs=get;list;watch
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions/finalizers,resourceNames=managementclusterregistrations.hyperfleet.redhat.com,verbs=update

// Reconciler applies the registration uniqueness policy and binding. Under
// server-side apply it restores only the fields it sets; fields that others add,
// such as a policy matchConditions entry, belong to their writers and stay.
type Reconciler struct {
	Client client.Client
	Scheme *runtime.Scheme
}

// Reconcile applies the policy and binding while the registration CRD exists
// and is not being deleted.
func (r *Reconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	crd := &apiextensionsv1.CustomResourceDefinition{}
	if err := r.Client.Get(ctx, types.NamespacedName{Name: CRDName}, crd); err != nil {
		// Garbage collection removes the owned objects with the CRD.
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !crd.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	for _, obj := range []client.Object{Policy(), Binding()} {
		kind := obj.GetObjectKind().GroupVersionKind().Kind
		if err := ctrl.SetControllerReference(crd, obj, r.Scheme); err != nil {
			return ctrl.Result{}, fmt.Errorf("set controller reference on %s %q: %w", kind, obj.GetName(), err)
		}
		if err := apply.Object(ctx, r.Client, obj); err != nil {
			return ctrl.Result{}, err
		}
	}
	return ctrl.Result{}, nil
}

// SetupWithManager registers the reconciler. Build the manager cache with
// CacheByObject, because the RBAC grants list and watch only by name.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("registration-admission-policy").
		For(&apiextensionsv1.CustomResourceDefinition{}).
		Owns(&admissionregistrationv1.ValidatingAdmissionPolicy{}).
		Owns(&admissionregistrationv1.ValidatingAdmissionPolicyBinding{}).
		Complete(r)
}
