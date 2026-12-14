package inventory

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	"github.com/cloudreve/Cloudreve/v4/ent"
	_ "github.com/cloudreve/Cloudreve/v4/ent/runtime"
	"github.com/cloudreve/Cloudreve/v4/ent/setting"
	"github.com/stretchr/testify/require"
)

func TestEnsureExternalIdentitySchemaIsIdempotent(t *testing.T) {
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "oidc-migration.db"))
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	client := ent.NewClient(ent.Driver(entsql.OpenDB(dialect.SQLite, db)))
	defer client.Close()
	ctx := context.Background()
	require.NoError(t, client.Schema.Create(ctx))
	require.NoError(t, ensureExternalIdentitySchema(ctx, client))
	require.NoError(t, ensureExternalIdentitySchema(ctx, client))
	require.Equal(t, 1, client.Setting.Query().Where(setting.NameEQ("db_version_external_identity_1")).CountX(ctx))
}
