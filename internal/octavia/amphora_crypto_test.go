/*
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

package octavia

import (
	"errors"
	"testing"

	octaviav1 "github.com/openstack-k8s-operators/octavia-operator/api/v1beta1"
)

func TestGenerateSSHKeysRejectsUnavailableMLDSA(t *testing.T) {
	_, _, err := generateSSHKeys(octaviav1.AmphoraSSHKeyAlgorithmMLDSA)
	if !errors.Is(err, ErrMLDSANotAvailable) {
		t.Fatalf("expected ErrMLDSANotAvailable, got %v", err)
	}
}

func TestGenerateCertificateKeyRejectsUnavailableMLDSA(t *testing.T) {
	_, _, err := generateCertificateKey(octaviav1.AmphoraCertificateKeyAlgorithmMLDSA, nil)
	if !errors.Is(err, ErrMLDSANotAvailable) {
		t.Fatalf("expected ErrMLDSANotAvailable, got %v", err)
	}
}

func TestGenerateSSHKeysRejectsUnknownAlgorithm(t *testing.T) {
	_, _, err := generateSSHKeys("unknown")
	if !errors.Is(err, ErrUnsupportedSSHKeyAlgorithm) {
		t.Fatalf("expected ErrUnsupportedSSHKeyAlgorithm, got %v", err)
	}
}

func TestGenerateCertificateKeyRejectsUnknownAlgorithm(t *testing.T) {
	_, _, err := generateCertificateKey("unknown", nil)
	if !errors.Is(err, ErrUnsupportedCertificateKeyAlgorithm) {
		t.Fatalf("expected ErrUnsupportedCertificateKeyAlgorithm, got %v", err)
	}
}
