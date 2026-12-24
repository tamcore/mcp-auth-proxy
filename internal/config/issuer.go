package config

import "net/url"

// IssuerFits reports whether an authorization response can come from the
// server of this upstream (RFC 9207). iss is the parameter of the response, and
// sent tells whether it was there. With a configured issuer it must be exactly
// that one. Otherwise it must have the origin of one of the two endpoints, and
// a server that does not send it is accepted.
func (o *UpstreamOAuthConfig) IssuerFits(iss string, sent bool) bool {
	if o.Issuer != "" {
		return sent && iss == o.Issuer
	}
	if !sent {
		return true
	}
	origin := originOf(iss)
	return origin != "" && (origin == originOf(o.AuthorizeURL) || origin == originOf(o.TokenURL))
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
