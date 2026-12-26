package theauth

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAuthorizeRequestSendsOnlySuppliedArguments(t *testing.T) {
	for _, tc := range []struct {
		name string
		args map[string]interface{}
		want string
	}{
		{"nil is left out", nil, ""},
		{"empty is sent", map[string]interface{}{}, `"arguments":{}`},
		{"values are sent", map[string]interface{}{"a": 1}, `"arguments":{"a":1}`},
	} {
		body, err := json.Marshal(authorizeBody{AgentID: "x", authorizeWire: wire(AuthorizeRequest{Action: "a", Resource: "r", Arguments: tc.args})})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(body), "arguments"); got != (tc.want != "") || !strings.Contains(string(body), tc.want) {
			t.Errorf("%s: body = %s", tc.name, body)
		}
	}
}
