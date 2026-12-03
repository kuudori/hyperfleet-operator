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

package desirestore_test

import (
	"testing"
	"time"

	"github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperfleetv1alpha1 "github.com/openshift-hyperfleet/hyperfleet-operator/api/v1alpha1"
	"github.com/openshift-hyperfleet/hyperfleet-operator/internal/component/desirestore"
)

func TestUniqueRegistrations(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	reg := func(name, issuer, partition string, created int) hyperfleetv1alpha1.ManagementClusterRegistration {
		return hyperfleetv1alpha1.ManagementClusterRegistration{
			ObjectMeta: metav1.ObjectMeta{
				Name:              name,
				CreationTimestamp: metav1.NewTime(base.Add(time.Duration(created) * time.Minute)),
			},
			Spec: hyperfleetv1alpha1.ManagementClusterRegistrationSpec{IssuerURL: issuer, Partition: partition},
		}
	}
	const issuerA, issuerB, issuerC = "https://a.example.com", "https://b.example.com", "https://c.example.com"

	cases := []struct {
		name           string
		regs           []hyperfleetv1alpha1.ManagementClusterRegistration
		wantUnique     []string
		wantDuplicates []string // name:field:heldBy
	}{
		{
			name:       "distinct registrations all render",
			regs:       []hyperfleetv1alpha1.ManagementClusterRegistration{reg("a", issuerA, "p-a", 0), reg("b", issuerB, "p-b", 1)},
			wantUnique: []string{"a", "b"},
		},
		{
			name:           "newer registration with a held issuer is skipped",
			regs:           []hyperfleetv1alpha1.ManagementClusterRegistration{reg("new", issuerA, "p-new", 5), reg("old", issuerA, "p-old", 1)},
			wantUnique:     []string{"old"},
			wantDuplicates: []string{"new:issuerURL:old"},
		},
		{
			name:           "newer registration with a held partition is skipped",
			regs:           []hyperfleetv1alpha1.ManagementClusterRegistration{reg("old", issuerA, "p", 1), reg("new", issuerB, "p", 2)},
			wantUnique:     []string{"old"},
			wantDuplicates: []string{"new:partition:old"},
		},
		{
			name:           "equal creation times keep the first name",
			regs:           []hyperfleetv1alpha1.ManagementClusterRegistration{reg("z", issuerA, "p-z", 0), reg("m", issuerA, "p-m", 0)},
			wantUnique:     []string{"m"},
			wantDuplicates: []string{"z:issuerURL:m"},
		},
		{
			name: "a skipped duplicate does not hold its other value",
			regs: []hyperfleetv1alpha1.ManagementClusterRegistration{
				reg("a", issuerA, "p-a", 0), reg("b", issuerA, "p-b", 1), reg("c", issuerC, "p-b", 2),
			},
			wantUnique:     []string{"a", "c"},
			wantDuplicates: []string{"b:issuerURL:a"},
		},
		{
			name: "no registrations",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := gomega.NewWithT(t)
			input := append([]hyperfleetv1alpha1.ManagementClusterRegistration(nil), tc.regs...)

			unique, duplicates := desirestore.UniqueRegistrations(tc.regs)

			var gotUnique, gotDuplicates []string
			for _, r := range unique {
				gotUnique = append(gotUnique, r.Name)
			}
			for _, d := range duplicates {
				gotDuplicates = append(gotDuplicates, d.Registration.Name+":"+d.Field+":"+d.HeldBy)
			}
			g.Expect(gotUnique).To(gomega.Equal(tc.wantUnique))
			g.Expect(gotDuplicates).To(gomega.Equal(tc.wantDuplicates))
			g.Expect(tc.regs).To(gomega.Equal(input), "input must not be reordered")
		})
	}
}
