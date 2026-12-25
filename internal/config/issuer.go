package config

import (
	"errors"
	"fmt"
	"net/url"
)

// ErrOtherIssuer means that an authorization response is not proven to come from
// the authorization server of the upstream.
var ErrOtherIssuer = errors.New("the answer names another issuer, or none; see oauth.issuer")

// Answer returns the parameters of an authorization response if it can come from
// the server of this upstream (RFC 9207). With a configured issuer, the response
// must name exactly that one. Otherwise the issuer is the origin of
// AuthorizeURL, and a server that does not send any is accepted.
func (o *UpstreamOAuthConfig) Answer(rawQuery string) (url.Values, error) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errors.New("the answer has invalid parameters")
	}
	for _, name := range []string{"iss", "state", "code", "error"} {
		if len(q[name]) > 1 {
			return nil, fmt.Errorf("the answer has more than one %s", name)
		}
	}
	if !q.Has("iss") {
		if o.Issuer != "" {
			return nil, ErrOtherIssuer
		}
		return q, nil
	}
	if want := o.issuer(); want == "" || q.Get("iss") != want {
		return nil, ErrOtherIssuer
	}
	return q, nil
}

func (o *UpstreamOAuthConfig) issuer() string {
	if o.Issuer != "" {
		return o.Issuer
	}
	u, err := url.Parse(o.AuthorizeURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// validateIssuer accepts what RFC 8414 allows, and http for tests and private
// servers.
func (o *UpstreamOAuthConfig) validateIssuer() error {
	if o.Issuer == "" {
		return nil
	}
	u, err := url.Parse(o.Issuer)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("oauth.issuer must be an http(s) URL without a user, a query and a fragment")
	}
	return nil
}
