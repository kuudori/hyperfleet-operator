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

package desirestore

import (
	"cmp"
	"slices"

	hyperfleetv1alpha1 "github.com/openshift-hyperfleet/hyperfleet-operator/api/v1alpha1"
)

// Duplicate is a registration that must not render a binding AuthConfig,
// because an older registration already holds its issuerURL or partition.
type Duplicate struct {
	Registration hyperfleetv1alpha1.ManagementClusterRegistration
	// Field is "issuerURL" or "partition".
	Field string
	// HeldBy names the registration that holds the value.
	HeldBy string
}

// UniqueRegistrations splits regs into the registrations that may render a
// binding AuthConfig and the duplicates to skip and report. The oldest
// registration keeps a value; equal creation times are ordered by name.
//
// Admission rejects duplicates (internal/registrationpolicy), but it checks
// against the API server's cache, so concurrent creates can both pass. A
// shared partition would give two AuthConfigs one host, and a shared issuer
// and subject would give one cluster's token both partitions.
func UniqueRegistrations(
	regs []hyperfleetv1alpha1.ManagementClusterRegistration,
) ([]hyperfleetv1alpha1.ManagementClusterRegistration, []Duplicate) {
	ordered := slices.Clone(regs)
	slices.SortFunc(ordered, func(a, b hyperfleetv1alpha1.ManagementClusterRegistration) int {
		return cmp.Or(
			a.CreationTimestamp.Compare(b.CreationTimestamp.Time),
			cmp.Compare(a.Name, b.Name),
		)
	})

	issuers := map[string]string{}
	partitions := map[string]string{}
	var unique []hyperfleetv1alpha1.ManagementClusterRegistration
	var duplicates []Duplicate
	for _, reg := range ordered {
		if holder, ok := issuers[reg.Spec.IssuerURL]; ok {
			duplicates = append(duplicates, Duplicate{Registration: reg, Field: "issuerURL", HeldBy: holder})
			continue
		}
		if holder, ok := partitions[reg.Spec.Partition]; ok {
			duplicates = append(duplicates, Duplicate{Registration: reg, Field: "partition", HeldBy: holder})
			continue
		}
		issuers[reg.Spec.IssuerURL] = reg.Name
		partitions[reg.Spec.Partition] = reg.Name
		unique = append(unique, reg)
	}
	return unique, duplicates
}
