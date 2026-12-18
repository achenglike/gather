package admin

import (
	"io"
	"net/http"
	"slices"
	"testing"
	"time"
)

func (f *fixture) issueFor(t *testing.T, name string, channels ...Channel) appResult {
	t.Helper()
	a := f.app(t, "POST", "", `{"name":"`+name+`"}`, 200)
	f.app(t, "PATCH", "/"+a.Application.ID, grantBody(channels...), 200)
	return a
}

func (a appResult) headers() []string { return []string{"Bearer " + a.Token} }

func TestApplicationTargets(t *testing.T) {
	f := setup(t)
	a, b := f.register(t), f.register(t)
	for _, c := range []Channel{a, b} {
		c.Business = "public"
		c.Trust = "public"
		c.Credentials = []Credential{{Version: 1, State: "active", EndpointVersion: 1}}
		f.channels[c.ID] = c
	}
	coding := f.issueFor(t, "coding", a)
	chat := f.issueFor(t, "chat", a, b)
	x, y := Target{a.ID, 1, "m"}, Target{b.ID, 1, "m"}
	both := []Target{x, y}
	codingAuto := Limits{Instance: both, Alias: both, Models: both}
	check := func(app appResult, want ...Target) {
		t.Helper()
		access, err := f.Authorize(app.headers(), codingAuto)
		if len(want) == 0 {
			if err != forbidden {
				t.Fatal("expected 403", err)
			}
		} else if err != nil || !slices.Equal(access.Targets(), want) || access.ApplicationID() != app.Application.ID {
			t.Fatal("unexpected authorization", err)
		}
	}
	check(coding, x)
	check(chat, x, y)
	for _, field := range []*[]Target{&codingAuto.Instance, &codingAuto.Alias, &codingAuto.Models} {
		*field = []Target{{a.ID, 1, "other"}, {a.ID, 2, "m"}, y}
		check(coding)
		check(chat, y)
		*field = nil
		check(chat)
		*field = both
	}
	f.want(t, 200, "PATCH", "channels/"+a.ID, 1, `{"enabled":false}`)
	check(coding)
	check(chat, y)
	f.app(t, "PATCH", "/"+coding.Application.ID, grantBody(a, b), 200)
	check(coding, y)
}

func TestApplicationPreview(t *testing.T) {
	f, c := withKey(t)
	upstream := f.route(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, directory) })
	a := f.issueFor(t, "coding", c)
	path := "/" + a.Application.ID
	ch := "channels/" + c.ID
	other := f.register(t)
	preview := func(reason string) {
		t.Helper()
		before := upstream.Received.Load()
		v := f.app(t, "GET", path, "", 200)
		if v.Excluded[other.ID] != "not_selected" || v.Excluded[c.ID] != reason || (len(v.Allowed) == 1) != (reason == "") {
			t.Fatal("wrong preview", reason, v.Excluded)
		}
		only := []Target{{c.ID, c.EndpointVersion, "test"}}
		_, err := f.Authorize(a.headers(), Limits{only, only, only})
		if (reason == "") != (err == nil) || upstream.Received.Load() != before {
			t.Fatal("preview mismatch or unexpected network", err)
		}
	}
	patch := func(body string) { c = f.want(t, 200, "PATCH", ch, c.Version, body) }
	activate := func(n string) {
		for _, action := range []string{"verify", "activate"} {
			c = f.want(t, 200, "POST", ch+"/credentials/"+n+"/"+action, c.Version, "")
		}
	}
	preview("pending")
	patch(`{"endpoint_version":1,"trust":"owned"}`)
	preview("probe_only")
	activate("1")
	patch(`{"endpoint_version":1,"business":"private"}`)
	preview("")
	patch(`{"name":"renamed"}`)
	preview("")
	c = f.want(t, 200, "POST", ch+"/credentials", c.Version, sampleKey)
	activate("2")
	preview("probe_only")
	patch(`{"endpoint_version":1,"business":"public"}`)
	preview("")
	patch(`{"endpoint":"https://example.com/new"}`)
	preview("endpoint_changed")
	patch(`{"endpoint":"https://example.com/custom/v1"}`)
	patch(`{"endpoint_version":3,"trust":"public","probe":true}`)
	c = f.want(t, 200, "POST", ch+"/credentials", c.Version, `{"endpoint_version":3,"key":"synthetic"}`)
	activate("3")
	patch(`{"endpoint_version":3,"business":"public"}`)
	f.restart(t)
	preview("endpoint_changed")
	f.app(t, "PATCH", path, grantBody(c), 200)
	preview("")
	patch(`{"endpoint_version":3,"probe":false}`)
	c = f.want(t, 200, "POST", ch+"/credentials/3/revoke", c.Version, "")
	preview("no_active_credential")
	patch(`{"enabled":false}`)
	preview("disabled")
	if upstream.Received.Load() != 3 {
		t.Fatal("unexpected calls")
	}
}

func TestAuthorizationRecheck(t *testing.T) {
	for _, action := range []string{"rotate", "disable", "revoke", "expiry", "replace", "model", "channel"} {
		t.Run(action, func(t *testing.T) {
			f := setup(t)
			now := time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
			f.now = func() time.Time { return now }
			a, b := f.register(t), f.register(t)
			for _, c := range []Channel{a, b} {
				c.Trust, c.Business = "public", "public"
				c.Credentials = []Credential{{Version: 1, State: "active", EndpointVersion: 1}}
				f.channels[c.ID] = c
			}
			key := f.app(t, "POST", "", `{"name":"test","expires_at":"2028-01-01T00:00:01Z"}`, 200)
			path := "/" + key.Application.ID
			f.app(t, "PATCH", path, grantBody(a), 200)
			x, y := Target{a.ID, 1, "m"}, Target{b.ID, 1, "m"}
			all := []Target{x, y}
			limits := Limits{all, all, all}
			access, err := f.Authorize(key.headers(), limits)
			if err != nil || f.Recheck(access, x, limits) != nil {
				t.Fatal("initial access", err)
			}
			access.Targets()[0] = y
			if f.Recheck(access, y, limits) != forbidden {
				t.Fatal("modified snapshot")
			}
			resume := make(chan struct{})
			result := make(chan error, 1)
			go func() { <-resume; result <- f.Recheck(access, x, limits) }()
			want := unauthorized
			switch action {
			case "expiry":
				now = now.Add(time.Second)
			case "replace":
				f.app(t, "PATCH", path, grantBody(b), 200)
				want = forbidden
				next, err := f.Authorize(key.headers(), limits)
				if err != nil || f.Recheck(access, y, limits) != forbidden || f.Recheck(next, y, limits) != nil {
					t.Error("new grant applied to wrong request")
				}
			case "model":
				limits.Models = nil
				want = forbidden
			case "channel":
				f.want(t, 200, "PATCH", "channels/"+a.ID, 1, `{"enabled":false}`)
				want = forbidden
			default:
				f.app(t, "POST", path+"/"+action, "", 200)
			}
			close(resume)
			if got := <-result; got != want {
				t.Fatal(got, want)
			}
		})
	}
}

func TestRecheckRequiresContinuousAuthorization(t *testing.T) {
	f := setup(t)
	x, y := f.register(t), f.register(t)
	for _, c := range []Channel{x, y} {
		c.Trust, c.Business = "public", "public"
		c.Credentials = []Credential{{Version: 1, State: "active", EndpointVersion: 1}}
		f.channels[c.ID] = c
	}
	key := f.issueFor(t, "editor", x, y)
	other := f.issueFor(t, "chat", x, y)
	path := "/" + key.Application.ID
	a, b := Target{x.ID, 1, "m"}, Target{y.ID, 1, "m"}
	both := []Target{a, b}
	limits := Limits{both, both, both}
	begin := func(k appResult) Access {
		t.Helper()
		access, err := f.Authorize(k.headers(), limits)
		if err != nil {
			t.Fatal(err)
		}
		return access
	}
	check := func(access Access, target Target, want error) {
		t.Helper()
		if got := f.Recheck(access, target, limits); got != want {
			t.Errorf("recheck = %v, want %v", got, want)
		}
	}
	chat := begin(other)
	initial := begin(key)
	f.app(t, "POST", path+"/disable", "", 200)
	f.app(t, "POST", path+"/enable", "", 200)
	check(initial, a, unauthorized)
	check(chat, a, nil)
	resumed := begin(key)
	check(resumed, a, nil)
	f.app(t, "PATCH", path, grantBody(y), 200)
	f.app(t, "PATCH", path, grantBody(x, y), 200)
	check(resumed, a, forbidden)
	check(resumed, b, nil)
	check(chat, a, nil)
	renewed := begin(key)
	f.app(t, "PATCH", path, `{"name":"renamed"}`, 200)
	check(renewed, a, nil)
	channel := "channels/" + x.ID
	f.want(t, 200, "PATCH", channel, 1, `{"enabled":false}`)
	f.want(t, 200, "PATCH", channel, 2, `{"enabled":true,"endpoint_version":1,"business":"public"}`)
	check(renewed, a, forbidden)
	check(chat, a, forbidden)
	check(renewed, b, nil)
	check(begin(key), a, nil)
}
