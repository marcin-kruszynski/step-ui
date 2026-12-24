package api

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm/logger"
	"step-ca-webui/internal/db"
)

func inventoryTest(t *testing.T, path string) (*db.Database, func(db.Role, string, string) *httptest.ResponseRecorder) {
	t.Helper()
	d, err := db.NewDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	sql, _ := d.DB.DB()
	t.Cleanup(func() { sql.Close() })
	h := NewHandlers(d, nil)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set(authenticatedAdminKey, &db.AdminUser{ID: 22, Username: "tester", Role: db.Role(c.GetHeader("TestRole"))})
	})
	r.GET("/api/certs", h.ListCertificates)
	r.GET("/api/certs/:id", h.GetCertificate)
	r.PUT("/api/certs/:id/metadata", adminOnly, h.UpdateMetadata)
	return d, func(role db.Role, path, body string) *httptest.ResponseRecorder {
		method := "GET"
		if body != "" {
			method = "PUT"
		}
		req := httptest.NewRequest(method, "/api/certs"+path, strings.NewReader(body))
		req.Header.Set("TestRole", string(role))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
}

func TestS02CreatedAtNanosecondPagination(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "inventory.db"))
	first := time.Date(2026, 3, 5, 10, 0, 0, 123000001, time.UTC)
	rows := []db.Certificate{
		{ID: "a", CreatedAt: first, Status: "active", NotAfter: first.Add(time.Hour)},
		{ID: "b", CreatedAt: first.Add(time.Nanosecond), Status: "active", NotAfter: first.Add(time.Hour)},
	}
	if err := d.DB.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
	for sort, want := range map[string][]string{
		"":                            {"b", "a"},
		"&sort=created_at&order=desc": {"b", "a"},
		"&sort=created_at&order=asc":  {"a", "b"},
	} {
		for offset, id := range want {
			path := fmt.Sprintf("?limit=1&offset=%d%s", offset, sort)
			w := call(db.RoleViewer, path, "")
			var result struct{ Certificates []inventoryResponse }
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Certificates) != 1 || result.Certificates[0].ID != id {
				t.Fatalf("%s: expected %s, got %d %s", path, id, w.Code, w.Body)
			}
		}
	}
}

func TestS02Pages(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "inventory.db"))
	now := time.Now().UTC()
	rows := make([]db.Certificate, 122)
	for i := range rows {
		rows[i] = db.Certificate{ID: fmt.Sprintf("id%03d", i), CN: "same", Status: "active", CreatedAt: now, NotAfter: now.Add(time.Hour), Serial: "18446744073709551616", SerialFormat: "decimal"}
	}
	rows[120].SANs = `["Łódź.example"]`
	rows[121].ArchivedAt = &now
	if err := d.DB.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if err := d.DB.Create(&db.CertificateArtifact{CertificateID: "id120", CertPEM: "dummy", ChainPEM: "dummy"}).Error; err != nil {
		t.Fatal(err)
	}
	var trace strings.Builder
	d.DB.Logger = logger.New(log.New(&trace, "", 0), logger.Config{LogLevel: logger.Info})
	list := func(role db.Role, path string, n, total int) []inventoryResponse {
		t.Helper()
		trace.Reset()
		w := call(role, "?"+path, "")
		var result struct {
			Certificates []inventoryResponse
			Total        int
			More         bool `json:"has_more"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Certificates) != n || result.Total != total {
			t.Fatalf("%s %d expected %d got %d total %d %s", path, w.Code, n, len(result.Certificates), result.Total, trace.String()[:min(900, trace.Len())])
		}
		if n == 0 && strings.Contains(trace.String(), "certificate_artifacts") {
			t.Fatal(trace.String())
		}
		if n > 0 && !strings.Contains(trace.String(), "certificate_id IN (") {
			t.Fatal(trace.String())
		}
		if strings.HasPrefix(path, "limit=50") && result.More != (n == 50) {
			t.Fatal("has_more")
		}
		return result.Certificates
	}
	for index, n := range []int{50, 50, 21, 0} {
		offset := index * 50
		page := list(db.RoleViewer, fmt.Sprintf("limit=50&offset=%d&sort=not_after", offset), n, 121)
		for i, row := range page {
			if row.ID != rows[offset+i].ID || row.HasRetainedCertificate != (row.ID == "id120") || row.HasRetainedChain != (row.ID == "id120") {
				t.Fatal(row.ID)
			}
		}
		for i, row := range rows {
			if strings.Contains(trace.String(), row.ID) != (i >= offset && i < offset+n) {
				t.Fatal("artifact scope", i)
			}
		}
		t.Log(offset, n)
	}
	for _, role := range []db.Role{db.RoleAdmin, db.RoleViewer} {
		if list(role, "q=ŁÓDŹ&expires_in=1&source=unknown&status=active", 1, 1)[0].ID != "id120" {
			t.Fatal(role)
		}
	}
	list(db.RoleViewer, "limit=0&q=0x10000000000000000", 121, 121)
	list(db.RoleViewer, "q=18446744073709551617", 0, 0)
	for _, bad := range []string{"sort=bad", "order=bad", "status=bad", "source=acme", "limit=-1", "offset=-1", "expires_in=-1", "q=a&q=b", "q=%00"} {
		if call(db.RoleViewer, "?"+bad, "").Code != 400 {
			t.Fatal(bad)
		}
	}
}

func TestS02Metadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inventory.db")
	d, call := inventoryTest(t, path)
	now := time.Now().UTC().Truncate(time.Second)
	cert := db.Certificate{ID: "x", OwnerUser: "original", Serial: "10", SerialFormat: "hex", Status: "active", NotAfter: now.Add(time.Hour)}
	if err := d.CreateCertificate(&cert); err != nil {
		t.Fatal(err)
	}
	for i, action := range []string{"issued", "renewed", "signed_csr", "delivery_failed", "issue_failed", "revoked"} {
		if err := d.LogAuditEvent(&db.AuditEvent{CertID: "x", Action: action, Timestamp: now.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	d.OnCertificate = func(db.CertificateEvent) { t.Error("unexpected notification") }
	const p = "/x/metadata"
	const body = `{"inventory_owner":" Ada ","service":"Web","version":0}`
	if call(db.RoleViewer, p, body).Code != 403 {
		t.Fatal("viewer")
	}
	for _, bad := range []string{"{}", body + "{}", strings.Replace(body, "Ada", strings.Repeat("x", 257), 1), strings.Replace(body, "service", "source", 1)} {
		if call(db.RoleAdmin, p, bad).Code != 400 {
			t.Fatal("validation")
		}
	}
	for v := 0; v < 2; v++ {
		ch := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() { ch <- call(db.RoleAdmin, p, strings.Replace(body, "0", fmt.Sprint(v), 1)) }()
		}
		codes := map[int]int{}
		for range 2 {
			w := <-ch
			codes[w.Code]++
			var res struct{ Certificate inventoryResponse }
			if json.Unmarshal(w.Body.Bytes(), &res) != nil || res.Certificate.Version != int64(v+1) || res.Certificate.InventoryOwner != "Ada" {
				t.Fatal(w.Code, w.Body)
			}
		}
		if codes[200] != 1 || codes[409] != 1 {
			t.Fatal(codes)
		}
	}
	if err := d.DB.Exec("CREATE TRIGGER broken BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'test'); END").Error; err != nil {
		t.Fatal(err)
	}
	clear := `{"inventory_owner":"","service":"","version":2}`
	if call(db.RoleAdmin, p, clear).Code != 500 {
		t.Fatal("audit")
	}
	sql, _ := d.DB.DB()
	sql.Close()
	d, call = inventoryTest(t, path)
	w := call(db.RoleViewer, "?owner=ad&service=WEB&source=step_ui&q=16", "")
	var r struct{ Certificates []inventoryResponse }
	if json.Unmarshal(w.Body.Bytes(), &r) != nil || len(r.Certificates) != 1 {
		t.Fatal(w.Body)
	}
	c := r.Certificates[0]
	if c.Version != 2 || c.Owner != "original" || c.LastObservedAt == nil || !c.LastObservedAt.Equal(now.Add(3*time.Minute)) {
		t.Fatal(c)
	}
	var events []db.AuditEvent
	if err := d.DB.Where("action = ?", "metadata_updated").Find(&events).Error; err != nil || len(events) != 2 {
		t.Fatal(events, err)
	}
	for _, event := range events {
		if event.Who != "tester" || event.CertID != "x" || event.Details != "" {
			t.Fatal(event)
		}
	}
	if err := d.DB.Exec("DROP TRIGGER broken").Error; err != nil {
		t.Fatal(err)
	}
	if w := call(db.RoleAdmin, p, clear); w.Code != 200 || !strings.Contains(w.Body.String(), `"inventory_owner":""`) {
		t.Fatal(w.Body)
	}
}

func TestS02FormatsSourcesAndStatus(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "formats.db"))
	now := time.Now().UTC().Truncate(time.Second)
	for i, action := range []string{"issued", "signed_csr", "delivery_failed", "renewed", "renew_failed", "metadata_updated", "issue", "signed", "delivery", "sign_failed"} {
		id := fmt.Sprint(i)
		row := db.Certificate{ID: id, Serial: "10", CN: "same", Status: "active", NotAfter: now.Add(time.Hour), KeyStrategy: "server"}
		if i == 0 {
			row.SerialFormat = "hex"
			row.NotAfter = now.Add(-time.Hour)
		}
		if i == 1 {
			row.SerialFormat = "decimal"
			row.Status = "revoked"
		}
		if i == 2 {
			row.SerialFormat = "other"
		}
		if err := d.CreateCertificate(&row); err != nil {
			t.Fatal(err)
		}
		if err := d.LogAuditEvent(&db.AuditEvent{CertID: id, Action: action, Timestamp: now}); err != nil {
			t.Fatal(err)
		}
		w := call(db.RoleViewer, "/"+id, "")
		var result struct{ Certificate inventoryResponse }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatal(w.Body)
		}
		c := result.Certificate
		if (c.Source == "step_ui") != (i < 4) || (c.LastObservedAt != nil) != (i < 4) || c.Version != 0 || c.InventoryOwner != "" {
			t.Fatal(action, c)
		}
	}
	for path, want := range map[string]string{
		"q=10&sort=cn": "123456789", "q=0x10": "0", "q=16": "0", "q=0xA": "1", "q=0x0A": "1", "q=0xA1": "",
		"sort=status&order=asc": "2345678901", "status=expired": "0", "status=active&source=step_ui&sort=cn": "23",
		"source=unknown&sort=cn": "456789", "q=AM&sort=days_left&order=asc": "0123456789",
	} {
		w := call(db.RoleViewer, "?"+path, "")
		var result struct{ Certificates []inventoryResponse }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatal(w.Body)
		}
		got := ""
		for _, c := range result.Certificates {
			got += c.ID
			if c.ID == "0" && c.Status != "expired" {
				t.Fatal(c)
			}
		}
		if got != want {
			t.Errorf("%s got %s want %s", path, got, want)
		}
	}
}

func TestS02SerialRoundTrip(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "serial.db"))
	for _, format := range []string{"decimal", "hex", "legacy"} {
		if err := d.CreateCertificate(&db.Certificate{ID: format, Serial: "101", SerialFormat: format, Status: "active", NotAfter: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		w := call(db.RoleViewer, "/"+format, "")
		var detail struct{ Certificate inventoryResponse }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &detail) != nil {
			t.Fatal(w.Body)
		}
		c := detail.Certificate
		want := format
		if format == "legacy" {
			want = ""
		}
		if c.Serial != "101" || c.SerialFormat != want {
			t.Fatal(c)
		}
	}
	for q, want := range map[string]string{"101": "decimal,legacy", "0x101": "hex"} {
		w := call(db.RoleViewer, "?sort=cn&q="+q, "")
		var list struct{ Certificates []inventoryResponse }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil {
			t.Fatal(w.Body)
		}
		var ids []string
		for _, c := range list.Certificates {
			if c.Serial != "101" || (c.SerialFormat == "hex") != (c.ID == "hex") {
				t.Fatal(c)
			}
			ids = append(ids, c.ID)
		}
		if strings.Join(ids, ",") != want {
			t.Fatal(q, ids)
		}
	}
}

func TestS02EditFilterFeedback(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "feedback.db"))
	for i := range 52 {
		id := fmt.Sprintf("row%02d", i)
		if err := d.CreateCertificate(&db.Certificate{ID: id, CN: "same"}); err != nil {
			t.Fatal(err)
		}
		if err := d.DB.Create(&db.InventoryMetadata{CertificateID: id, InventoryOwner: "ΟΣ", Service: "Batch", Version: 1}).Error; err != nil {
			t.Fatal(err)
		}
	}
	checkPage := func(offset, total int) {
		t.Helper()
		w := call(db.RoleViewer, fmt.Sprintf("?owner=οσ&service=atC&sort=cn&limit=50&offset=%d", offset), "")
		var result struct {
			Total        int
			Certificates []inventoryResponse
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Total != total || len(result.Certificates) != min(50, total-offset) {
			t.Fatal(w.Code, result.Total)
		}
	}
	checkPage(0, 52)
	const path = "/row00/metadata"
	for _, tc := range []struct {
		version              int
		owner, service, want string
		code                 int
	}{
		{1, " οσ ", "atC", "service", 200},
		{1, "team", "mai", "owner", 409},
		{1, "οσ", "MAIL", "", 409},
		{1, "team", "Batch", "owner,service", 409},
	} {
		body := fmt.Sprintf(`{"inventory_owner":"ΟΣ","service":"Mail","version":%d,"filter_owner":%q,"filter_service":%q}`, tc.version, tc.owner, tc.service)
		w := call(db.RoleAdmin, path, body)
		var response struct{ Certificate inventoryResponse }
		if w.Code != tc.code || json.Unmarshal(w.Body.Bytes(), &response) != nil || strings.Join(response.Certificate.UnmatchedFilters, ",") != tc.want {
			t.Fatal(w.Code, w.Body)
		}
	}
	checkPage(0, 51)
	checkPage(50, 51)
}

func TestS02NaturalPagesAndSerialFragments(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "natural.db"))
	for i := 0; i < 51; i++ {
		row := db.Certificate{ID: fmt.Sprintf("r%02d", i), CN: "alpha", Status: "active", NotAfter: time.Now().Add(time.Hour)}
		switch i {
		case 49:
			row.CN, row.Serial, row.SerialFormat = "host2", "123456", "decimal"
		case 50:
			row.CN, row.Serial, row.SerialFormat = "host10", "234", "hex"
		case 0:
			row.Serial, row.SerialFormat = "234", "decimal"
		}
		if err := d.CreateCertificate(&row); err != nil {
			t.Fatal(err)
		}
	}
	for q, want := range map[string]string{
		"offset=49&limit=1": "r49", "offset=50&limit=1": "r50",
		"q=234": "r00", "q=0x234": "r50", "q=345": "r49", "q=x23": "r50",
		"q=34": "r00,r49,r50", "q=34&limit=1&offset=2": "r50",
		"q=234&offset=1": "", "q=10": "r50",
	} {
		w := call(db.RoleViewer, "?sort=cn&order=asc&"+q, "")
		var list struct{ Certificates []inventoryResponse }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil {
			t.Fatal(w.Body)
		}
		var ids []string
		for _, c := range list.Certificates {
			ids = append(ids, c.ID)
		}
		if strings.Join(ids, ",") != want {
			t.Errorf("%s got %v want %s", q, ids, want)
		}
	}
}

func TestS02ObservationPrecisionAndArchiveConflict(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "precision.db"))
	now := time.Now().UTC().Truncate(time.Second)
	if err := d.CreateCertificate(&db.Certificate{ID: "x", Status: "revoked", NotAfter: now}); err != nil {
		t.Fatal(err)
	}
	latest := now.Add(123456789 * time.Nanosecond)
	for _, stamp := range []time.Time{latest, latest.Add(-time.Nanosecond)} {
		if err := d.LogAuditEvent(&db.AuditEvent{CertID: "x", Timestamp: stamp, Action: "issued"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"", "/x"} {
		var result struct {
			Certificate  inventoryResponse
			Certificates []inventoryResponse
		}
		w := call(db.RoleViewer, path, "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatal(w.Body)
		}
		if path == "" {
			result.Certificate = result.Certificates[0]
		}
		if got := result.Certificate.LastObservedAt; got == nil || !got.Equal(latest) {
			t.Fatal(path, got)
		}
	}
	if err := d.DB.Model(&db.Certificate{}).Where("id=?", "x").Update("archived_at", now).Error; err != nil {
		t.Fatal(err)
	}
	w := call(db.RoleAdmin, "/x/metadata", `{"version":0,"inventory_owner":"Ada","service":""}`)
	var result struct{ Certificate inventoryResponse }
	if w.Code != 409 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Certificate.ArchivedAt == nil || result.Certificate.Version != 0 {
		t.Fatal(w.Body)
	}
}

func TestS02UnicodeFoldAcrossInventory(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "fold.db"))
	row := db.Certificate{ID: "greek", CN: "ΟΣ-abc.example.test", SANs: `["host.ΟΣ","ς-alias","İstanbul.test"]`, Status: "active", NotAfter: time.Now().Add(time.Hour)}
	if err := d.CreateCertificate(&row); err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{200, 409} {
		body := `{"inventory_owner":"ΟΣ","service":"ς-İstanbul","version":0,"filter_owner":"ος","filter_service":"Σ-istanbul"}`
		w := call(db.RoleAdmin, "/greek/metadata", body)
		var result struct{ Certificate inventoryResponse }
		if w.Code != code || json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Certificate.UnmatchedFilters) != 0 {
			t.Fatal(code, w.Code, w.Body)
		}
	}
	for _, q := range []string{"ος-ABC", "οσ-abc", "host.ος", "host.οσ", "Σ-ALIAS", "σ-alias", "istanbul.test"} {
		w := call(db.RoleViewer, "?owner=ος&service=σ-istanbul&q="+q, "")
		var list struct{ Certificates []inventoryResponse }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil || len(list.Certificates) != 1 || list.Certificates[0].ID != row.ID {
			t.Fatal(q, w.Code, w.Body)
		}
	}
}

func TestS02ExpirySnapshot(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "expiry.db"))
	now := time.Now().UTC().Truncate(time.Second)
	for _, row := range []db.Certificate{
		{ID: "past", Status: "active", NotAfter: now.Add(-time.Hour)},
		{ID: "unknown", Status: "unverified", NotAfter: now.Add(-time.Hour)},
		{ID: "future", Status: "active", NotAfter: now.Add(time.Hour)},
	} {
		if err := d.CreateCertificate(&row); err != nil {
			t.Fatal(err)
		}
	}
	for query, want := range map[string]string{
		"limit=0": "past,unknown,future", "status=active": "future", "expires_in=1": "future",
		"status=expired": "past", "status=unverified": "unknown",
	} {
		w := call(db.RoleViewer, "?sort=days_left&order=asc&"+query, "")
		var list struct{ Certificates []inventoryResponse }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &list) != nil {
			t.Fatal(w.Code, w.Body)
		}
		var ids []string
		var snapshot int64
		for i, cert := range list.Certificates {
			ids = append(ids, cert.ID)
			if cert.ExpiryMS == nil || (*cert.ExpiryMS > 0) != (cert.ID == "future") {
				t.Fatal(query, cert)
			}
			at := cert.NotAfter.UnixMilli() - *cert.ExpiryMS
			if i > 0 && at != snapshot {
				t.Fatal("inconsistent expiry reference", snapshot, at)
			}
			snapshot = at
		}
		if strings.Join(ids, ",") != want {
			t.Fatal(query, ids)
		}
	}
}

func TestS02RejectBOMWithoutChangingMetadata(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "bom.db"))
	if err := d.CreateCertificate(&db.Certificate{ID: "x", Status: "active", NotAfter: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	original := db.InventoryMetadata{CertificateID: "x", InventoryOwner: "Team\uFEFFLegacy", Service: "Dispatch", Version: 1}
	if err := d.DB.Create(&original).Error; err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"inventory_owner", "service", "filter_owner", "filter_service"} {
		for _, value := range []string{"\uFEFF", "Team\uFEFFAurora"} {
			body := map[string]any{"inventory_owner": "Ada", "service": "Mail", "version": 1}
			body[key] = value
			data, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			if w := call(db.RoleAdmin, "/x/metadata", string(data)); w.Code != 400 {
				t.Fatal(key, w.Code, w.Body)
			}
		}
	}
	for _, key := range []string{"q", "owner", "service"} {
		if w := call(db.RoleViewer, "?"+key+"=%EF%BB%BF", ""); w.Code != 400 {
			t.Fatal(key, w.Code, w.Body)
		}
	}
	var stored db.InventoryMetadata
	if err := d.DB.First(&stored, "certificate_id=?", "x").Error; err != nil || stored != original {
		t.Fatal(err, stored)
	}
	var updates int64
	if err := d.DB.Model(&db.AuditEvent{}).Where("action=?", "metadata_updated").Count(&updates).Error; err != nil || updates != 0 {
		t.Fatal(err, updates)
	}
	if w := call(db.RoleAdmin, "/x/metadata", `{"inventory_owner":"Team\u200DAurora","service":"😀","version":1}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
}

func TestS02MetadataAccountPrecondition(t *testing.T) {
	d, call := inventoryTest(t, filepath.Join(t.TempDir(), "inventory.db"))
	if err := d.CreateCertificate(&db.Certificate{ID: "x", Status: "active", NotAfter: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	const path = "/x/metadata"
	const draft = `{"expected_admin_id":11,"inventory_owner":"Draft A","service":"","version":0}`
	if w := call(db.RoleAdmin, path, draft); w.Code != 412 || !strings.Contains(w.Body.String(), "Account changed") || strings.Contains(w.Body.String(), "tester") {
		t.Fatal(w.Code, w.Body)
	}
	if w := call(db.RoleViewer, path, draft); w.Code != 403 {
		t.Fatal(w.Code, w.Body)
	}
	for _, model := range []any{&db.InventoryMetadata{}, &db.AuditEvent{}} {
		var count int64
		if err := d.DB.Model(model).Count(&count).Error; err != nil || count != 0 {
			t.Fatal(model, count, err)
		}
	}
	if w := call(db.RoleAdmin, path, `{"expected_admin_id":22,"inventory_owner":"Team B","service":"","version":0}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var saved db.InventoryMetadata
	if err := d.DB.First(&saved).Error; err != nil || saved.Version != 1 || saved.InventoryOwner != "Team B" {
		t.Fatal(saved, err)
	}
	var events []db.AuditEvent
	if err := d.DB.Find(&events).Error; err != nil || len(events) != 1 || events[0].Who != "tester" || events[0].Action != "metadata_updated" {
		t.Fatal(events, err)
	}
	if w := call(db.RoleAdmin, path, `{"inventory_owner":"Legacy","service":"","version":1}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
}
