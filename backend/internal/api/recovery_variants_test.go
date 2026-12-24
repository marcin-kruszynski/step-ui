//go:build linux

package api

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"step-ca-webui/internal/auth"
	"step-ca-webui/internal/db"
)

func syntheticLeaf(t *testing.T, f *deliveryTest, n int64, key crypto.Signer, dns []string, ips []net.IP) {
	t.Helper()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: "leaf.test"}, DNSNames: dns, IPAddresses: ips, NotBefore: f.ca.root.NotBefore, NotAfter: f.ca.root.NotAfter}
	der, err := x509.CreateCertificate(rand.Reader, leaf, f.ca.root, key.Public(), f.ca.signing)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEAF", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	fixturePrivate(t, key)
}

func fixturePrivate(t *testing.T, key crypto.Signer) {
	t.Helper()
	data, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEY", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: data})))
}

func TestRecoveryMLDSA(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			f := setupDelivery(t)
			kind := strings.ToLower(params.String())
			path, body := "/issue", `{"cn":"leaf.test","key_type":"`+kind+`"}`
			for i := range 3 {
				key, err := mldsa.GenerateKey(params)
				if err != nil {
					t.Fatal(err)
				}
				syntheticLeaf(t, f, int64(100+i), key, nil, nil)
				if i == 2 {
					other, err := mldsa.GenerateKey(params)
					if err != nil {
						t.Fatal(err)
					}
					fixturePrivate(t, other)
					failure := f.request(t, "POST", path, body, 502)
					if failure.Code != "unknown" || failure.Download != nil {
						t.Fatal("mismatched pair accepted")
					}
					break
				}
				result := f.request(t, "POST", path, body, 200)
				if result.Certificate.KeyType != kind || result.Download == nil || result.Certificate.KeyDelivery != "prepared" {
					t.Fatal("missing ML-DSA delivery")
				}
				data := result.Download.Data
				archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
				if err != nil {
					t.Fatal("invalid ZIP")
				}
				for name, want := range map[string]string{"privkey.pem": "KEY", "cert.pem": "LEAF"} {
					file, err := archive.Open(name)
					if err != nil {
						t.Fatal("missing file")
					}
					got, err := io.ReadAll(file)
					file.Close()
					if err != nil || string(got) != os.Getenv(want) {
						t.Fatal("incorrect file")
					}
				}
				path, body = "/"+result.Certificate.ID+"/renew", ""
			}
			var count int64
			calls, _ := os.ReadFile(f.calls)
			if f.db.DB.Model(&db.Certificate{}).Count(&count).Error != nil || count != 2 || len(f.notifications) != 2 || strings.Count(string(calls), "ca certificate") != 3 {
				t.Fatal("unexpected ML-DSA effects")
			}
			t.Log("issue and renewal delivered once each, mismatched key refused")
		})
	}
}

const expanded = "2001:0db8:0:0:0:0:0:1"
const short = "2001:db8::1"

func ipv6Body(ip string) string { return `{"cn":"leaf.test","sans":["` + ip + `"]}` }

func TestRecoveryIPv6(t *testing.T) {
	for _, scenario := range []string{"expanded", "short", "different address", "wrong type", "CSR", "CSR mismatch", "CSR wrong type"} {
		t.Run(scenario, func(t *testing.T) {
			f := setupDelivery(t)
			key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			ips := []net.IP{net.ParseIP(short)}
			expected := 200
			var names []string
			switch scenario {
			case "different address", "CSR mismatch":
				ips = []net.IP{net.ParseIP("2001:db8::2")}
				expected = 502
			case "wrong type", "CSR wrong type":
				ips = nil
				names = []string{short}
				expected = 502
			}
			syntheticLeaf(t, f, 100, key, names, ips)
			path, body := "/issue", ipv6Body(expanded)
			if scenario == "short" {
				body = ipv6Body(short)
			}
			if strings.HasPrefix(scenario, "CSR") {
				file := filepath.Join(filepath.Dir(f.calls), "step")
				script, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(file, []byte(strings.Replace(string(script), `"ca certificate")`, `"ca sign") printf '%s' "$LEAF" > "$4";;
 "ca certificate")`, 1)), 0700); err != nil {
					t.Fatal(err)
				}
				der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "leaf.test"}, IPAddresses: []net.IP{net.ParseIP(expanded)}}, key)
				if err != nil {
					t.Fatal(err)
				}
				req, _ := json.Marshal(SignCSRRequest{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))})
				path, body = "/csr", string(req)
			}
			w := opRequest(opRouter(f.Handlers), f.cookie, path, "attempt", body, "")
			if w.Code != expected {
				t.Fatalf("HTTP %d", w.Code)
			}
			if expected == 502 && (!strings.Contains(w.Body.String(), `"code":"unknown"`) || len(f.notifications) != 0) {
				t.Fatal("bad SAN accepted")
			}
			if expected == 200 && len(f.notifications) != 1 {
				t.Fatal("missing issuance")
			}
		})
	}
}

func TestRecoveryIPv6Reservations(t *testing.T) {
	for _, old := range []bool{false, true} {
		f := setupDelivery(t)
		r := opRouter(f.Handlers)
		t.Setenv("FAIL_AT", "ca")
		if opRequest(r, f.cookie, "/issue", "first", ipv6Body(expanded), "").Code != 500 {
			t.Fatal("missing pending attempt")
		}
		if old {
			// S03 stored the raw SAN digest only.
			intent := rawIssueIntent(IssueRequest{CN: "leaf.test", SANs: []string{expanded}, KeyType: "ec-p384"}, "")
			if f.db.DB.Exec("UPDATE operations SET intent_version=NULL,intent=?", intent).Error != nil {
				t.Fatal("legacy fixture")
			}
		}
		if opRequest(r, f.cookie, "/issue", "first", ipv6Body(expanded), "").Code != 200 || opRequest(r, f.cookie, "/issue", "first", ipv6Body(short), "").Code != 409 {
			t.Fatal("same-key comparison changed")
		}
		if opRequest(r, f.cookie, "/issue", "exact", ipv6Body(expanded), "").Code != 200 {
			t.Fatal("exact pending replay")
		}
		w := opRequest(r, f.cookie, "/issue", "equivalent", ipv6Body(short), "")
		if old && w.Code != 409 || !old && (w.Code != 200 || !strings.Contains(w.Body.String(), `"key":"first"`)) {
			t.Fatalf("equivalent replay, legacy=%t HTTP %d", old, w.Code)
		}
		calls, _ := os.ReadFile(f.calls)
		if strings.Count(string(calls), "ca certificate") != 1 {
			t.Fatal("duplicate signature")
		}
		if !old && opRequest(r, f.cookie, "/issue", "different", ipv6Body("2001:db8::2"), "").Code != 500 {
			t.Fatal("different address conflated")
		}
	}
}

func TestRecoveryJournalSerialConflict(t *testing.T) {
	for _, firstSaved := range []bool{false, true} {
		f := setupDelivery(t)
		if !firstSaved {
			if err := f.db.DB.Exec("CREATE TRIGGER stop_first BEFORE INSERT ON certificates BEGIN SELECT RAISE(FAIL,'fixture');END").Error; err != nil {
				t.Fatal(err)
			}
		}
		r := opRouter(f.Handlers)
		body := `{"cn":"leaf.test","retain_certificate":true}`
		first := opRequest(r, f.cookie, "/issue", "a", body, "")
		if firstSaved && first.Code != 200 || !firstSaved && first.Code != 500 {
			t.Fatal("first outcome")
		}
		if err := f.db.DB.Exec("DROP TRIGGER IF EXISTS stop_first").Error; err != nil {
			t.Fatal(err)
		}
		d, err := db.NewDatabase(filepath.Join(filepath.Dir(f.calls), "inventory.db"))
		if err != nil {
			t.Fatal(err)
		}
		pool, _ := d.DB.DB()
		defer pool.Close()
		h := NewHandlers(d, f.stepClient)
		d.OnCertificate = func(db.CertificateEvent) { t.Fatal("conflict notified") }
		other := db.AdminUser{Username: "another", Role: db.RoleAdmin}
		if err = d.DB.Create(&other).Error; err != nil {
			t.Fatal(err)
		}
		token, err := auth.CreateSession(d.DB, other.ID)
		if err != nil {
			t.Fatal(err)
		}
		cookie := &http.Cookie{Name: sessionCookieName, Value: token}
		f.ca.pair(t, 123456, "other.test")
		second := opRequest(opRouter(h), cookie, "/issue", "b", strings.Replace(body, "leaf.test", "other.test", 1), "")
		if second.Code != 500 || !strings.Contains(second.Body.String(), `"serial_conflict":true`) || strings.Contains(second.Body.String(), "download") {
			t.Fatal("duplicate delivered")
		}
		var rows []db.Certificate
		if d.DB.Find(&rows).Error != nil || len(rows) != map[bool]int{true: 1}[firstSaved] {
			t.Fatal("unexpected inventory")
		}
		if firstSaved {
			path := "certs/" + rows[0].ID
			if exercise(h, cookie, "POST", path+"/revoke", "", "").Code != 409 {
				t.Fatal("disputed revocation allowed")
			}
			if !strings.Contains(exercise(h, cookie, "GET", path, "", "").Body.String(), `"serial_conflict":true`) {
				t.Fatal("inventory warning missing")
			}
		}
		for k, actor := range map[string]*http.Cookie{"a": f.cookie, "b": cookie} {
			var op db.Operation
			if d.DB.Where("original_key=?", k).Take(&op).Error != nil {
				t.Fatal("lost proof")
			}
			marker := markerFor(t, h, actor)
			path := "operations/" + op.ID
			read := exercise(h, actor, "GET", path, "", marker)
			if !strings.Contains(read.Body.String(), `"serial_conflict":true`) || !strings.Contains(read.Body.String(), `"repairable":false`) {
				t.Fatal("conflicting decision")
			}
			data, _ := json.Marshal(decision{version(op), "verified_leaf", "storage_failure", true})
			if exercise(h, actor, "POST", path+"/reconcile", string(data), marker).Code != 409 {
				t.Fatal("conflict repaired")
			}
		}
		calls, _ := os.ReadFile(f.calls)
		if strings.Count(string(calls), "ca certificate") != 2 || strings.Contains(string(calls), "ca revoke") {
			t.Fatal("unexpected CA calls")
		}
		t.Logf("first saved=%t signatures=2 revocations=0 records=%d", firstSaved, len(rows))
	}
}

func TestRecoveryMLDSAParametersAndExport(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			f := setupDelivery(t)
			key, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			syntheticLeaf(t, f, 100, key, nil, nil)
			request := func(kind string) string {
				return `{"cn":"leaf.test","format":"pfx","key_type":"` + kind + `","pfx_password":"test-export"}`
			}
			kind := strings.ToLower(params.String())
			wrong := "ml-dsa-44"
			if kind == wrong {
				wrong = "ml-dsa-65"
			}
			refused := f.request(t, "POST", "/issue", request(wrong), 502)
			if refused.Code != "unknown" || refused.Download != nil {
				t.Fatal("wrong ML-DSA parameters accepted")
			}
			result := f.request(t, "POST", "/issue", request(kind), 200)
			if result.Download == nil || result.Certificate.KeyType != kind {
				t.Fatal("missing export")
			}
			calls, _ := os.ReadFile(f.calls)
			if strings.Count(string(calls), "certificate p12") != 1 {
				t.Fatal("expected exactly one fake export")
			}
		})
	}
}

func TestRecoveryIPv6Renewal(t *testing.T) {
	f := setupDelivery(t)
	f.bindFixture(t)
	if err := f.db.CreateCertificate(&db.Certificate{ID: "source", CN: "leaf.test", SANs: `["` + expanded + `"]`, Serial: "17", SerialFormat: "decimal", Status: "active", KeyStrategy: "server", KeyType: "ec-p384", NotAfter: f.ca.root.NotAfter}); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	syntheticLeaf(t, f, 18, key, nil, []net.IP{net.ParseIP(short)})
	if err = f.db.DB.Exec("CREATE TRIGGER reject_insert BEFORE INSERT ON certificates BEGIN SELECT RAISE(FAIL,'fixture');END").Error; err != nil {
		t.Fatal(err)
	}
	r := opRouter(f.Handlers)
	w := opRequest(r, f.cookie, "/source/renew", "inherited", "", "")
	if w.Code != 500 || !strings.Contains(w.Body.String(), `"inventory_failed"`) {
		t.Fatal("inherited IPv6 SAN not verified")
	}
	w = opRequest(r, f.cookie, "/source/renew", "equivalent", ipv6Body(short), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"key":"inherited"`) {
		t.Fatal("renewal alias not bound")
	}
	calls, _ := os.ReadFile(f.calls)
	if strings.Count(string(calls), "ca certificate") != 1 {
		t.Fatal("repeated IPv6 renewal")
	}
}

func TestRecoveryMappedReservations(t *testing.T) {
	const plain, mapped, full = "192.0.2.1", "::ffff:192.0.2.1", "0000:0000:0000:0000:0000:ffff:c000:0201"
	for _, path := range []string{"/issue", "/source/renew"} {
		for _, tc := range []struct {
			before, after  string
			legacy, replay bool
		}{
			{mapped, plain, true, false}, {plain, mapped, true, true}, {full, plain, true, false}, {mapped, full, true, false},
			{expanded, short, true, false}, {plain, full, false, true}, {full, plain, false, true},
		} {
			t.Run(path+"/"+tc.before+"/"+tc.after, func(t *testing.T) {
				f := setupDelivery(t)
				previous := ""
				if path != "/issue" {
					previous = "source"
					f.bindFixture(t)
					if err := f.db.CreateCertificate(&db.Certificate{ID: previous, CN: "leaf.test", SANs: "[]", Serial: "17", SerialFormat: "decimal", Status: "active", KeyStrategy: "server", KeyType: "ec-p384", NotAfter: f.ca.root.NotAfter}); err != nil {
						t.Fatal(err)
					}
				}
				t.Setenv("FAIL_AT", "ca")
				if opRequest(opRouter(f.Handlers), f.cookie, path, "old", ipv6Body(tc.before), "").Code != 500 {
					t.Fatal("missing initial attempt")
				}
				if tc.legacy {
					intent := rawIssueIntent(IssueRequest{CN: "leaf.test", SANs: []string{tc.before}, KeyType: "ec-p384"}, previous)
					if err := f.db.DB.Exec("UPDATE operations SET intent_version=NULL,intent=?", intent).Error; err != nil {
						t.Fatal(err)
					}
				}
				d, err := db.NewDatabase(filepath.Join(filepath.Dir(f.calls), "inventory.db"))
				if err != nil {
					t.Fatal(err)
				}
				pool, _ := d.DB.DB()
				defer pool.Close()
				r := opRouter(NewHandlers(d, f.stepClient))
				check := func(key, ip string, want int) {
					t.Helper()
					w := opRequest(r, f.cookie, path, key, ipv6Body(ip), "")
					if w.Code != want || want == 200 && !strings.Contains(w.Body.String(), `"key":"old"`) {
						t.Fatalf("%s HTTP %d, expected %d and correct binding", key, w.Code, want)
					}
					if want == 409 && key != "old" {
						var n int64
						if !strings.Contains(w.Body.String(), `"code":"unknown"`) || d.DB.Model(&db.OperationKey{}).Where("key=?", key).Count(&n).Error != nil || n != 0 {
							t.Fatal("ambiguous request associated with another operation")
						}
					}
				}
				check("old", tc.before, 200)
				check("old", tc.after, 409)
				check("exact", tc.before, 200)
				if tc.replay {
					check("alias", tc.after, 200)
				} else {
					check("alias", tc.after, 409)
				}
				if tc.legacy {
					check("different", "192.0.2.2", 409)
				}
				calls, _ := os.ReadFile(f.calls)
				if strings.Count(string(calls), "ca certificate") != 1 {
					t.Fatal("repeated signing after restart")
				}
				if !tc.legacy {
					check("different", "192.0.2.2", 500)
					return
				}
				other := db.AdminUser{Username: "another", Role: db.RoleAdmin}
				if err = d.DB.Create(&other).Error; err != nil {
					t.Fatal(err)
				}
				token, err := auth.CreateSession(d.DB, other.ID)
				if err != nil {
					t.Fatal(err)
				}
				if opRequest(r, &http.Cookie{Name: sessionCookieName, Value: token}, path, "old", ipv6Body(tc.after), "").Code != 500 {
					t.Fatal("other owner blocked")
				}
				f.request(t, "POST", path, ipv6Body(tc.after), 500)
				if err = d.DB.Model(&db.Operation{}).Where("intent_version IS NULL").Update("state", "completed").Error; err != nil {
					t.Fatal(err)
				}
				check("exact", tc.before, 200)
				check("fresh", tc.after, 500)
				calls, _ = os.ReadFile(f.calls)
				if strings.Count(string(calls), "ca certificate") != 4 {
					t.Fatal("independent attempts did not reach fake signer")
				}
			})
		}
	}
}

func TestRecoveryRecipientRole(t *testing.T) {
	for _, path := range []string{"/issue", "/source/renew", "/csr"} {
		for _, isCA := range []bool{true, false} {
			role := "service"
			if isCA {
				role = "CA"
			}
			t.Run(path+"/"+role, func(t *testing.T) {
				f := setupDelivery(t)
				f.bindFixture(t)
				if path == "/source/renew" {
					if err := f.db.CreateCertificate(&db.Certificate{ID: "source", CN: "leaf.test", SANs: "[]", Serial: "17", SerialFormat: "decimal", Status: "active", KeyStrategy: "server", KeyType: "ec-p384", NotAfter: f.ca.root.NotAfter}); err != nil {
						t.Fatal(err)
					}
				}
				generate := func() *ecdsa.PrivateKey {
					key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					return key
				}
				issue := func(n int64, ca bool, parent *x509.Certificate, signer, key *ecdsa.PrivateKey) (*x509.Certificate, string) {
					template := &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: "leaf.test"}, BasicConstraintsValid: true, IsCA: ca, NotBefore: parent.NotBefore, NotAfter: parent.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature}
					if ca {
						template.KeyUsage |= x509.KeyUsageCertSign
					}
					if n == 71 {
						template.Subject.CommonName = "Fixture intermediate"
					}
					der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
					if err != nil {
						t.Fatal(err)
					}
					cert, err := x509.ParseCertificate(der)
					if err != nil {
						t.Fatal(err)
					}
					return cert, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
				}
				issuerKey, key := generate(), generate()
				issuer, chain := issue(71, true, f.ca.root, f.ca.signing, issuerKey)
				leaf, recipient := issue(72, isCA, issuer, issuerKey, key)
				t.Setenv("LEAF", recipient+chain)
				body := `{"cn":"leaf.test","retain_certificate":true}`
				if path == "/csr" {
					file := filepath.Join(filepath.Dir(f.calls), "step")
					script, err := os.ReadFile(file)
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(file, []byte(strings.Replace(string(script), `"ca certificate")`, `"ca sign") printf '%s' "$LEAF" > "$4";;
 "ca certificate")`, 1)), 0700); err != nil {
						t.Fatal(err)
					}
					der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: leaf.Subject}, key)
					if err != nil {
						t.Fatal(err)
					}
					req, _ := json.Marshal(SignCSRRequest{CSRPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), RetainCertificate: true})
					body = string(req)
				} else {
					fixturePrivate(t, key)
				}
				r := opRouter(f.Handlers)
				w := opRequest(r, f.cookie, path, "attempt", body, "")
				if !isCA {
					if w.Code != 200 || len(f.notifications) != 1 || !strings.Contains(w.Body.String(), map[bool]string{true: "cert_pem", false: "download"}[path == "/csr"]) {
						t.Fatalf("service result HTTP %d", w.Code)
					}
					return
				}
				if w.Code != 502 || !strings.Contains(w.Body.String(), `"code":"unknown"`) {
					t.Fatalf("CA recipient HTTP %d, want 502 unknown", w.Code)
				}
				for _, field := range []string{"download", "cert_pem", "chain_pem", "certificate", "private_key"} {
					if strings.Contains(w.Body.String(), `"`+field+`"`) {
						t.Fatal("unexpected delivery")
					}
				}
				var op db.Operation
				if f.db.DB.Take(&op).Error != nil || op.State != "unknown" || op.Proof != "" || op.CertificateID != "" || len(f.notifications) != 0 {
					t.Fatal("unexpected evidence or notification")
				}
				marker := markerFor(t, f.Handlers, f.cookie)
				detail := "operations/" + op.ID
				if !strings.Contains(exercise(f.Handlers, f.cookie, "GET", detail, "", marker).Body.String(), `"repairable":false`) {
					t.Fatal("repair offered")
				}
				data, _ := json.Marshal(decision{version(op), "verified_leaf", "storage_failure", true})
				if exercise(f.Handlers, f.cookie, "POST", detail+"/reconcile", string(data), marker).Code != 409 {
					t.Fatal("repair accepted")
				}
				for _, read := range []struct{ path, key, body string }{{"/status", "attempt", ""}, {path, "attempt", body}, {path, "alias", body}} {
					res := opRequest(r, f.cookie, read.path, read.key, read.body, "")
					if res.Code != 200 || !strings.Contains(res.Body.String(), `"state":"unknown"`) || !strings.Contains(res.Body.String(), `"key":"attempt"`) {
						t.Fatal("unsafe replay")
					}
				}
				var count int64
				if f.db.DB.Model(&db.Certificate{}).Where("id <> ?", "source").Count(&count).Error != nil || count != 0 || len(f.notifications) != 0 {
					t.Fatal("inventory or notification changed")
				}
				calls, _ := os.ReadFile(f.calls)
				if strings.Count(string(calls), "ca certificate")+strings.Count(string(calls), "ca sign") != 1 || strings.Contains(string(calls), "ca revoke") {
					t.Fatal("unexpected signer or revocation calls")
				}
			})
		}
	}
}
