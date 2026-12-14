package controllers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"os"
	"strings"
	"time"

	"github.com/cloudreve/Cloudreve/v4/application/dependency"
	"github.com/cloudreve/Cloudreve/v4/ent"
	"github.com/cloudreve/Cloudreve/v4/ent/externalidentity"
	entuser "github.com/cloudreve/Cloudreve/v4/ent/user"
	"github.com/cloudreve/Cloudreve/v4/inventory"
	"github.com/cloudreve/Cloudreve/v4/pkg/serializer"
	"github.com/cloudreve/Cloudreve/v4/pkg/util"
	usersvc "github.com/cloudreve/Cloudreve/v4/service/user"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gin-gonic/gin"
	"github.com/gofrs/uuid"
	"golang.org/x/oauth2"
)

const externalIssuer = "https://52dmeme.com"
const externalRedirect = "https://cloudreve.liuyuexue.cv/auth/callback"
const externalCookie = "cr_external_state"
const externalPrefix = "external_oidc_"

type externalFlow struct {
	Verifier string `json:"verifier"`
	Nonce    string `json:"nonce"`
}
type externalClaims struct {
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
}

func externalRandom() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func externalConfig(ctx context.Context) (*oidc.Provider, oauth2.Config, error) {
	id, secret := os.Getenv("CR_OIDC_CLIENT_ID"), os.Getenv("CR_OIDC_CLIENT_SECRET")
	if id == "" || secret == "" {
		return nil, oauth2.Config{}, errors.New("OIDC is not configured")
	}
	p, err := oidc.NewProvider(ctx, externalIssuer)
	if err != nil {
		return nil, oauth2.Config{}, err
	}
	endpoint := p.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	return p, oauth2.Config{ClientID: id, ClientSecret: secret, Endpoint: endpoint, RedirectURL: externalRedirect, Scopes: []string{oidc.ScopeOpenID, "profile", "email"}}, nil
}
func externalError(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusBadRequest, gin.H{"error": "用尽欢登录失败，请重试；如持续失败，请联系管理员。"})
}

// ExternalLoginStart creates a browser-bound authorization request.
func ExternalLoginStart(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Second)
	defer cancel()
	_, config, err := externalConfig(ctx)
	if err != nil {
		externalError(c)
		return
	}
	state, err := externalRandom()
	if err != nil {
		externalError(c)
		return
	}
	verifier, err := externalRandom()
	if err != nil {
		externalError(c)
		return
	}
	nonce, err := externalRandom()
	if err != nil {
		externalError(c)
		return
	}
	payload, err := json.Marshal(externalFlow{verifier, nonce})
	if err != nil {
		externalError(c)
		return
	}
	if err = dependency.FromContext(c).KV().Set(externalPrefix+state, string(payload), 600); err != nil {
		externalError(c)
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{Name: externalCookie, Value: state, Path: "/api/v4/session/external", MaxAge: 600, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"url": config.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))})
}

// ExternalLoginFinish verifies the OIDC response and issues a normal Cloudreve session.
func ExternalLoginFinish(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	var req struct {
		Code   string `json:"code"`
		State  string `json:"state"`
		Issuer string `json:"issuer"`
	}
	if c.ShouldBindJSON(&req) != nil || req.Code == "" || req.State == "" || (req.Issuer != "" && req.Issuer != externalIssuer) {
		externalError(c)
		return
	}
	cookie, err := c.Cookie(externalCookie)
	if err != nil || subtle.ConstantTimeCompare([]byte(cookie), []byte(req.State)) != 1 {
		externalError(c)
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{Name: externalCookie, Path: "/api/v4/session/external", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	dep := dependency.FromContext(c)
	cached, ok := dep.KV().Get(externalPrefix + req.State)
	if !ok {
		externalError(c)
		return
	}
	if dep.KV().Delete(externalPrefix+req.State) != nil {
		externalError(c)
		return
	}
	encoded, ok := cached.(string)
	if !ok {
		externalError(c)
		return
	}
	var flow externalFlow
	if json.Unmarshal([]byte(encoded), &flow) != nil || flow.Nonce == "" || flow.Verifier == "" {
		externalError(c)
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	provider, config, err := externalConfig(ctx)
	if err != nil {
		externalError(c)
		return
	}
	token, err := config.Exchange(ctx, req.Code, oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		externalError(c)
		return
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		externalError(c)
		return
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: config.ClientID, SupportedSigningAlgs: []string{oidc.ES256}}).Verify(ctx, raw)
	if err != nil || idToken.Subject == "" || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(flow.Nonce)) != 1 {
		externalError(c)
		return
	}
	var claims externalClaims
	if idToken.Claims(&claims) != nil {
		externalError(c)
		return
	}
	u, err := externalFindOrCreate(ctx, dep, idToken.Subject, claims)
	if err != nil || u.Status != entuser.StatusActive {
		externalError(c)
		return
	}
	if u.TwoFactorSecret != "" {
		id, err := uuid.NewV4()
		if err != nil {
			externalError(c)
			return
		}
		if dep.KV().Set(fmt.Sprintf("user_2fa_%s", id), u.ID, 600) != nil {
			externalError(c)
			return
		}
		c.JSON(http.StatusOK, serializer.Response{Code: serializer.CodeNotFullySuccess, Data: id.String()})
		return
	}
	util.WithValue(c, inventory.UserCtx{}, u)
	response, err := usersvc.IssueToken(c)
	if err != nil {
		externalError(c)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, serializer.Response{Data: response})
}

func externalFindOrCreate(ctx context.Context, dep dependency.Dep, subject string, claims externalClaims) (*ent.User, error) {
	db := dep.DBClient()
	existing, err := db.ExternalIdentity.Query().Where(externalidentity.Issuer(externalIssuer), externalidentity.Subject(subject)).Only(ctx)
	load := context.WithValue(ctx, inventory.LoadUserGroup{}, true)
	if err == nil {
		return dep.UserClient().GetByID(load, existing.UserID)
	}
	if !ent.IsNotFound(err) {
		return nil, err
	}
	hash := sha256.Sum256([]byte(externalIssuer + "\x00" + subject))
	address := "oidc-" + hex.EncodeToString(hash[:]) + "@identity.invalid"
	if claims.EmailVerified {
		if parsed, e := mail.ParseAddress(claims.Email); e == nil && strings.EqualFold(parsed.Address, claims.Email) && len(claims.Email) <= 100 {
			if _, e = dep.UserClient().GetByEmail(ctx, strings.ToLower(claims.Email)); ent.IsNotFound(e) {
				address = strings.ToLower(claims.Email)
			} else if e != nil {
				return nil, e
			}
		}
	}
	groupID := dep.SettingProvider().DefaultGroup(ctx)
	uc, tx, txCtx, err := inventory.WithTx(ctx, dep.UserClient())
	if err != nil {
		return nil, err
	}
	defer inventory.Rollback(tx)
	nick := []rune(strings.TrimSpace(claims.Name))
	if len(nick) > 100 {
		nick = nick[:100]
	}
	u, err := uc.Create(txCtx, &inventory.NewUserArgs{Email: address, Nick: string(nick), Status: entuser.StatusActive, GroupID: groupID})
	if err != nil {
		return nil, err
	}
	if _, err = uc.GetClient().ExternalIdentity.Create().SetIssuer(externalIssuer).SetSubject(subject).SetUserID(u.ID).Save(txCtx); err != nil {
		return nil, err
	}
	if err = inventory.Commit(tx); err != nil {
		return nil, err
	}
	return dep.UserClient().GetByID(load, u.ID)
}
