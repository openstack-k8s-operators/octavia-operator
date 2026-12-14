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

package v1beta1

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/validation/field"
)

func TestOctaviaSpecBaseDefaultAmphoraCrypto(t *testing.T) {
	spec := OctaviaSpecBase{}

	spec.Default()

	if spec.AmphoraCrypto.SSHKeyAlgorithm != AmphoraSSHKeyAlgorithmECDSA {
		t.Fatalf("expected SSH key algorithm %q, got %q", AmphoraSSHKeyAlgorithmECDSA, spec.AmphoraCrypto.SSHKeyAlgorithm)
	}
	if spec.AmphoraCrypto.CertificateKeyAlgorithm != AmphoraCertificateKeyAlgorithmRSA {
		t.Fatalf("expected certificate key algorithm %q, got %q", AmphoraCertificateKeyAlgorithmRSA, spec.AmphoraCrypto.CertificateKeyAlgorithm)
	}
}

func TestValidateAmphoraCryptoRejectsUnavailableMLDSA(t *testing.T) {
	spec := OctaviaSpecBase{
		AmphoraCrypto: AmphoraCrypto{
			SSHKeyAlgorithm:         AmphoraSSHKeyAlgorithmMLDSA,
			CertificateKeyAlgorithm: AmphoraCertificateKeyAlgorithmMLDSA,
		},
	}

	errs := spec.validateAmphoraCrypto(field.NewPath("spec"))
	if len(errs) != 2 {
		t.Fatalf("expected two validation errors, got %d: %v", len(errs), errs)
	}
	for _, err := range errs {
		if !strings.Contains(err.Detail, "not available in this operator build") {
			t.Errorf("expected unavailable error, got %q", err.Detail)
		}
	}
}

func TestValidateAmphoraCryptoAcceptsLegacyAlgorithms(t *testing.T) {
	spec := OctaviaSpecBase{
		AmphoraCrypto: AmphoraCrypto{
			SSHKeyAlgorithm:         AmphoraSSHKeyAlgorithmECDSA,
			CertificateKeyAlgorithm: AmphoraCertificateKeyAlgorithmRSA,
		},
	}

	if errs := spec.validateAmphoraCrypto(field.NewPath("spec")); len(errs) != 0 {
		t.Fatalf("expected legacy algorithms to be accepted, got %v", errs)
	}
}
