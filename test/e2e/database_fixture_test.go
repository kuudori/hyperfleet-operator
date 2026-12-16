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
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/openshift-hyperfleet/hyperfleet-operator/test/utils"
)

func (f *postgresFixture) createTLSFixture(dns []string) []byte {
	ca, cert, key, err := generateMetricsServingCertificate(dns, postgresTLSSecretName+" CA")
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	err = f.createSecret(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: postgresTLSSecretName},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{corev1.TLSCertKey: cert, corev1.TLSPrivateKeyKey: key},
	}, &f.tlsUID)
	ExpectWithOffset(1, err).To(Succeed())
	return ca
}

func provisionDesireStore() {
	createHyperfleetAPIRole()
	provisionSQL := loadDesireStoreProvisionSQL()
	execPsql("postgres", "hyperfleet", provisionSQL)

	verifyDesireStoreCatalogPrivileges()
	verifyDesireStoreDefaultPrivileges()
	verifyDatabaseIsolation()
}

func createHyperfleetAPIRole() {
	// hyperfleet_api is not owner/superuser, so PUBLIC revocation is exercised
	// via documented grants, not owner bypass.
	cmd := exec.Command("kubectl", "exec", "-i",
		"deployment/"+postgresOperandName, "-n", namespace, "-c", "postgresql",
		"--", "psql", "-v", "ON_ERROR_STOP=1", "-U", "hyperfleet", "-d", "hyperfleet")
	cmd.Stdin = strings.NewReader(`
CREATE ROLE hyperfleet_api LOGIN PASSWORD 'hyperfleet_api'
  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
GRANT USAGE, CREATE ON SCHEMA public TO hyperfleet_api;
`)
	_, err := utils.Run(cmd)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
}

func loadDesireStoreProvisionSQL() string {
	dir, err := utils.GetProjectDir()
	ExpectWithOffset(1, err).NotTo(HaveOccurred())

	path := filepath.Join(dir, "hack/database/desire-store-provision.sql")
	sqlBytes, err := os.ReadFile(path)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	return string(sqlBytes)
}

func execPsql(database, user, sql string) {
	cmd := exec.Command("kubectl", "exec", "-i",
		"deployment/"+postgresOperandName, "-n", namespace, "-c", "postgresql",
		"--", "psql", "-v", "ON_ERROR_STOP=1", "-U", user, "-d", database)
	cmd.Stdin = strings.NewReader(sql + "\n")
	_, err := utils.Run(cmd)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
}

func verifyDesireStoreCatalogPrivileges() {
	cmd := exec.Command("kubectl", "exec",
		"deployment/"+postgresOperandName, "-n", namespace, "-c", "postgresql",
		"--", "psql", "-v", "ON_ERROR_STOP=1", "-U", "hyperfleet", "-d", "desire_store", "-Atc",
		"SELECT pg_get_userbyid(nspowner), has_schema_privilege('desire_store_app', 'desire_store', 'USAGE'), "+
			"has_database_privilege('desire_store_app', 'desire_store', 'CONNECT'), "+
			"has_database_privilege('desire_store_app', 'hyperfleet', 'CONNECT'), "+
			"has_database_privilege('desire_store_app', 'hyperfleet', 'TEMPORARY'), "+
			"has_database_privilege('hyperfleet_api', 'hyperfleet', 'CONNECT'), "+
			"has_database_privilege('hyperfleet_api', 'hyperfleet', 'TEMPORARY') "+
			"FROM pg_namespace WHERE nspname = 'desire_store'")
	output, err := utils.Run(cmd)
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	ExpectWithOffset(1, strings.TrimSpace(output)).To(Equal("desire_store_migrate|t|t|f|f|t|t"))
}

func verifyDesireStoreDefaultPrivileges() {
	// Throws-away table proves ALTER DEFAULT PRIVILEGES: future tables grant DML to app.
	runAs := func(user, password, sql string) (string, error) {
		cmd := exec.Command("kubectl", "exec", "-i",
			"deployment/"+postgresOperandName, "-n", namespace, "-c", "postgresql",
			"--", "sh", "-s")
		cmd.Stdin = strings.NewReader(
			"PGPASSWORD=" + password + " PGSSLMODE=require psql -h 127.0.0.1 -U " + user +
				" -d desire_store -v ON_ERROR_STOP=1 -Atc '" + sql + "'\n")
		return utils.Run(cmd)
	}

	_, err := runAs("desire_store_migrate", "desire_store_migrate",
		"CREATE TABLE desire_store.e2e_priv_probe(id int)")
	ExpectWithOffset(1, err).NotTo(HaveOccurred())

	_, err = runAs("desire_store_migrate", "desire_store_migrate",
		"INSERT INTO desire_store.e2e_priv_probe(id) VALUES (1)")
	ExpectWithOffset(1, err).NotTo(HaveOccurred())

	output, err := runAs("desire_store_app", "desire_store_app",
		"SELECT * FROM desire_store.e2e_priv_probe")
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	ExpectWithOffset(1, strings.TrimSpace(output)).To(Equal("1"))

	_, err = runAs("desire_store_app", "desire_store_app",
		"INSERT INTO desire_store.e2e_priv_probe(id) VALUES (2)")
	ExpectWithOffset(1, err).NotTo(HaveOccurred())

	_, err = runAs("desire_store_app", "desire_store_app",
		"UPDATE desire_store.e2e_priv_probe SET id = 3 WHERE id = 2")
	ExpectWithOffset(1, err).NotTo(HaveOccurred())

	_, err = runAs("desire_store_app", "desire_store_app",
		"DELETE FROM desire_store.e2e_priv_probe WHERE id = 3")
	ExpectWithOffset(1, err).NotTo(HaveOccurred())

	output, err = runAs("desire_store_app", "desire_store_app",
		"CREATE TABLE desire_store.e2e_priv_probe_denied(id int)")
	ExpectWithOffset(1, err).To(HaveOccurred())
	ExpectWithOffset(1, output).To(ContainSubstring("permission denied"))

	_, err = runAs("desire_store_migrate", "desire_store_migrate",
		"DROP TABLE desire_store.e2e_priv_probe")
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
}

func verifyDatabaseIsolation() {
	tryLogin := func(database string) (string, error) {
		cmd := exec.Command("kubectl", "exec", "-i",
			"deployment/"+postgresOperandName, "-n", namespace, "-c", "postgresql",
			"--", "sh", "-s")
		cmd.Stdin = strings.NewReader(
			"PGPASSWORD=desire_store_app PGSSLMODE=require psql -h 127.0.0.1 " +
				"-U desire_store_app -d " + database + " -Atc 'SELECT current_user'\n")
		return utils.Run(cmd)
	}

	output, err := tryLogin("desire_store")
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
	ExpectWithOffset(1, strings.TrimSpace(output)).To(Equal("desire_store_app"))

	output, err = tryLogin("hyperfleet")
	ExpectWithOffset(1, err).To(HaveOccurred())
	ExpectWithOffset(1, output).To(ContainSubstring("permission denied for database"))
}

func (f *postgresFixture) createDatabaseSecret(ca []byte) {
	err := f.createSecret(context.Background(), &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: postgresSecretName},
		Data: map[string][]byte{
			"db.host": []byte(postgresOperandName), "db.port": []byte("5432"),
			"db.name": []byte("hyperfleet"), "db.user": []byte("hyperfleet_api"),
			"db.password": []byte("hyperfleet_api"), "ca.crt": ca,
		},
	}, &f.databaseUID)
	ExpectWithOffset(1, err).To(Succeed())
}
