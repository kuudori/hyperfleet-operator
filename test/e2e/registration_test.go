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

package e2e

import (
	"fmt"
	"os/exec"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/openshift-hyperfleet/hyperfleet-operator/test/utils"
)

// checkRegistrationAdministration exercises the registration RBAC.
//
// The negative assertions (edit/view users denied access) only hold without
// OLM: OLM aggregates owned-API rules into the edit and view ClusterRoles,
// granting broader access. Those checks run only in kind mode.
func checkRegistrationAdministration() {
	const (
		resource    = "managementclusterregistrations.hyperfleet.redhat.com"
		adminUser   = "registration-e2e-admin"
		editUser    = "registration-e2e-editor"
		viewUser    = "registration-e2e-viewer"
		roleName    = "hyperfleet-operator-managementclusterregistration-admin-role"
		createVerb  = "create"
		asFlag      = "--as"
		authCommand = "auth"
		canICommand = "can-i"
		patchVerb   = "patch"
		updateVerb  = "update"
	)

	// Always bind the admin role; only bind edit/view when testing negative assertions.
	_, err := utils.Run(exec.Command("kubectl", createVerb, "clusterrolebinding", "registration-e2e-admin",
		"--clusterrole", roleName, "--user", adminUser))
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(func() {
		_, err := utils.Run(exec.Command("kubectl", "delete", "clusterrolebinding", "registration-e2e-admin",
			"--ignore-not-found=true"))
		Expect(err).NotTo(HaveOccurred())
	})

	By("rejecting remote Applier self-registration")
	applierSA := "system:serviceaccount:management-cluster:applier"
	applierArgs := []string{asFlag, applierSA, asGroupFlag, authenticatedGroup,
		asGroupFlag, serviceAccountsGroup,
		asGroupFlag, serviceAccountsGroup + ":management-cluster"}
	for _, verb := range []string{getVerb, listVerb, watchVerb, createVerb, updateVerb, patchVerb, deleteVerb} {
		args := append([]string{authCommand, canICommand, verb, resource}, applierArgs...)
		Expect(managerCanIWithArgs(args, "")).To(BeFalse(),
			"remote Applier should not be allowed to %s registrations", verb)
	}
	applierCreateArgs := append([]string{createVerb}, applierArgs...)
	sampleMCR := "config/samples/hyperfleet_v1alpha1_managementclusterregistration.yaml"
	applierCreateArgs = append(applierCreateArgs, "-f", sampleMCR)
	output, createErr := utils.Run(exec.Command("kubectl", applierCreateArgs...))
	Expect(createErr).To(HaveOccurred())
	Expect(output).To(ContainSubstring("Forbidden"))

	if kindMode {
		for _, binding := range []struct{ name, role, user string }{
			{"registration-e2e-editor", "edit", editUser},
			{"registration-e2e-generic-admin", "admin", editUser},
			{"registration-e2e-viewer", "view", viewUser},
		} {
			_, err := utils.Run(exec.Command("kubectl", createVerb, "clusterrolebinding", binding.name,
				"--clusterrole", binding.role, "--user", binding.user))
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() {
				_, err := utils.Run(exec.Command("kubectl", "delete", "clusterrolebinding", binding.name,
					"--ignore-not-found=true"))
				Expect(err).NotTo(HaveOccurred())
			})
		}

		By("rejecting generic edit/view roles without OLM aggregation")
		for _, subject := range []string{editUser, viewUser} {
			identityArgs := []string{asFlag, subject, asGroupFlag, authenticatedGroup}
			for _, verb := range []string{getVerb, listVerb, watchVerb, createVerb, updateVerb, patchVerb, deleteVerb} {
				args := append([]string{authCommand, canICommand, verb, resource}, identityArgs...)
				Expect(managerCanIWithArgs(args, "")).To(BeFalse())
			}
			args := append([]string{createVerb}, identityArgs...)
			args = append(args, "-f", "config/samples/hyperfleet_v1alpha1_managementclusterregistration.yaml")
			cmd := exec.Command("kubectl", args...)
			output, err := utils.Run(cmd)
			Expect(err).To(HaveOccurred())
			Expect(output).To(ContainSubstring("Forbidden"))
		}
	}

	By("allowing explicit registration administration")
	_, err = utils.Run(exec.Command("kubectl", createVerb, asFlag, adminUser,
		"-f", "config/samples/hyperfleet_v1alpha1_managementclusterregistration.yaml"))
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(func() {
		_, err := utils.Run(exec.Command("kubectl", "delete", resource, "mc-01", "--ignore-not-found=true"))
		Expect(err).NotTo(HaveOccurred())
	})
	_, err = utils.Run(exec.Command("kubectl", patchVerb, resource, "mc-01", asFlag, adminUser,
		"--type=merge", "-p", `{"spec":{"partition":"mc-02"}}`))
	Expect(err).NotTo(HaveOccurred())
	output, err = utils.Run(exec.Command("kubectl", "get", resource, "mc-01", asFlag, adminUser,
		"-o", "jsonpath={.spec.partition}"))
	Expect(err).NotTo(HaveOccurred())
	Expect(strings.TrimSpace(output)).To(Equal("mc-02"))
	_, err = utils.Run(exec.Command("kubectl", "delete", resource, "mc-01", asFlag, adminUser))
	Expect(err).NotTo(HaveOccurred())
}

const (
	registrationResource   = "managementclusterregistrations.hyperfleet.redhat.com"
	registrationSample     = "config/samples/hyperfleet_v1alpha1_managementclusterregistration.yaml"
	registrationSampleName = "mc-01"
	registrationManifest   = `apiVersion: hyperfleet.redhat.com/v1alpha1
kind: ManagementClusterRegistration
metadata:
  name: %s
spec:
  issuerURL: %s
  subject: system:serviceaccount:hyperfleet:applier
  audience: hyperfleet-desire-store
  partition: %s
`
)

func createRegistration(name, issuerURL, partition string) (string, error) {
	cmd := exec.Command("kubectl", "create", "-f", "-")
	cmd.Stdin = strings.NewReader(fmt.Sprintf(registrationManifest, name, issuerURL, partition))
	return utils.Run(cmd)
}

func deleteRegistration(name string) {
	GinkgoHelper()
	_, err := utils.Run(exec.Command("kubectl", "delete", registrationResource, name, "--ignore-not-found=true"))
	Expect(err).NotTo(HaveOccurred())
}

// checkRegistrationUniqueness exercises the admission policy the operator
// creates: a registration may not reuse another registration's issuer or
// partition.
func checkRegistrationUniqueness() {
	const (
		sampleIssuer    = "https://issuer.mc-01.example.com"
		partitionTaken  = "partition mc-01 is already bound by registration mc-01"
		issuerTaken     = "issuerURL https://issuer.mc-01.example.com is already bound by registration mc-01"
		otherIssuerHost = "https://issuer.%s.example.com"
	)

	_, err := utils.Run(exec.Command("kubectl", "create", "-f", registrationSample))
	Expect(err).NotTo(HaveOccurred())
	// Registered before any create, so a record that admission wrongly accepts
	// is still removed.
	for _, name := range []string{registrationSampleName, "mc-probe", "mc-dup", "mc-other"} {
		DeferCleanup(deleteRegistration, name)
	}

	By("waiting for the operator-created policy to reject a duplicate partition")
	Eventually(func() error {
		output, err := createRegistration("mc-probe", fmt.Sprintf(otherIssuerHost, "mc-probe"), registrationSampleName)
		if err == nil {
			// Not deleteRegistration: an assertion here would fail the spec
			// instead of retrying, and DeferCleanup removes mc-probe anyway.
			_, _ = utils.Run(exec.Command("kubectl", "delete", registrationResource, "mc-probe", "--ignore-not-found=true"))
			return fmt.Errorf("the policy does not reject a duplicate partition yet")
		}
		if !strings.Contains(output, partitionTaken) {
			return err
		}
		return nil
	}).Should(Succeed())

	By("rejecting a different issuer that claims a bound partition")
	output, err := createRegistration("mc-dup", fmt.Sprintf(otherIssuerHost, "mc-dup"), registrationSampleName)
	Expect(err).To(HaveOccurred())
	Expect(output).To(ContainSubstring(partitionTaken))

	By("rejecting a different partition that claims a bound issuer")
	output, err = createRegistration("mc-other", sampleIssuer, "mc-other")
	Expect(err).To(HaveOccurred())
	Expect(output).To(ContainSubstring(issuerTaken))

	By("accepting the partition again after its registration is deleted")
	deleteRegistration(registrationSampleName)
	Eventually(func() error {
		_, err := createRegistration("mc-dup", fmt.Sprintf(otherIssuerHost, "mc-dup"), registrationSampleName)
		return err
	}).Should(Succeed())
}
