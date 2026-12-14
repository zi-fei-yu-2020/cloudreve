package controllers

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent"
	_ "github.com/cloudreve/Cloudreve/v4/ent/runtime"
	"github.com/cloudreve/Cloudreve/v4/inventory"
	"github.com/cloudreve/Cloudreve/v4/pkg/boolset"
	"github.com/cloudreve/Cloudreve/v4/pkg/setting"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type externalTestSettings struct {
	setting.Provider
	group int
}

func (s externalTestSettings) DefaultGroup(context.Context) int { return s.group }

type externalTestDep struct {
	dependency.Dep
	db    *ent.Client
	group int
}

func (d externalTestDep) DBClient() *ent.Client            { return d.db }
func (d externalTestDep) UserClient() inventory.UserClient { return inventory.NewUserClient(d.db) }
func (d externalTestDep) SettingProvider() setting.Provider {
	return externalTestSettings{group: d.group}
}

func TestExternalIdentityCreatesAndReusesIndependentUser(t *testing.T) {
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "oidc.db")+"?_fk=1")
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	client := ent.NewClient(ent.Driver(entsql.OpenDB(dialect.SQLite, db)))
	defer client.Close()
	ctx := context.Background()
	require.NoError(t, client.Schema.Create(ctx))
	group, err := client.Group.Create().SetName("user").SetPermissions(&boolset.BooleanSet{}).Save(ctx)
	require.NoError(t, err)
	admin, err := client.User.Create().SetEmail("existing@example.com").SetNick("admin").SetGroupID(group.ID).Save(ctx)
	require.NoError(t, err)
	dep := externalTestDep{db: client, group: group.ID}
	claims := externalClaims{Email: "existing@example.com", EmailVerified: true, Name: "External"}
	created, err := externalFindOrCreate(ctx, dep, "external-subject", claims)
	require.NoError(t, err)
	require.NotEqual(t, admin.ID, created.ID)
	require.True(t, strings.HasSuffix(created.Email, "@identity.invalid"))
	again, err := externalFindOrCreate(ctx, dep, "external-subject", externalClaims{Email: "changed@example.com", EmailVerified: true})
	require.NoError(t, err)
	require.Equal(t, created.ID, again.ID)
	require.Equal(t, 2, client.User.Query().CountX(ctx))
	require.NoError(t, dep.UserClient().Delete(ctx, created.ID))
	require.Equal(t, 0, client.ExternalIdentity.Query().CountX(ctx))
}

func TestExternalCallbackRejectsUnboundState(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/", ExternalLoginFinish)
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"code":"code","state":"attacker"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: externalCookie, Value: "different"})
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, req)
	require.Equal(t, http.StatusBadRequest, recorder.Code)
	require.Equal(t, "no-store", recorder.Header().Get("Cache-Control"))
}
