package schemas

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	sha := strings.Repeat("a", 64)
	good := map[string][]string{
		ActionShell:  {`{"action":"shell","with":{"command":"id"}}`},
		ActionHTTP:   {`{"action":"http","with":{"url":"https://x","expect_status":[200]}}`},
		ActionRunSQL: {`{"action":"run_sql","with":{"dsn":"d","query":"q","params":[1,"a",null]}}`},
		ActionGoss:   {`{"action":"goss","with":{"gossfile":"file: {}","vars":{"a":1}}}`},
		Cancel:       {`{}`},
		AppDeploy: {
			`{"mode":"run","bundle":{"inline":"eA=="},"sha256":"` + sha + `"}`,
			`{"mode":"plan","bundle":{"git":"https://x/y","commit":"` + sha[:40] + `"}}`,
			`{"mode":"run","bundle":{"oci":"reg:5000/a/b@sha256:` + sha + `"},"params":{"l":["a"]},"secrets":{"k":"v"}}`,
		},
	}
	bad := map[string][]string{
		ActionShell: {
			`{"action":"shell","with":{}}`,
			`{"action":"shell","with":{"command":"id","sudo":true}}`,
			`{"action":"shell","with":{"Command":"id"}}`,
			`{"action":"shell","with":{"command":"id","command":"rm"}}`,
			`{"action":"shell","with":{"command":"id"},"job":{}}`,
			`{"action":"shell","with":{"command":"id"}} {}`,
		},
		ActionHTTP: {`{"action":"http","with":{"url":"file:///etc/passwd"}}`, `{"action":"http","with":{"url":"https://x","insecure":true}}`},
		Cancel:     {`{"job_id":"x"}`, `[]`},
		AppDeploy: {
			`{"mode":"run","bundle":{"inline":"eA=="}}`,
			`{"mode":"run","bundle":{"git":"https://x/y","commit":"main"}}`,
			`{"mode":"run","bundle":{"oci":"reg/a:latest"}}`,
			`{"mode":"run","bundle":{"oci":"reg/a:v1@sha256:` + sha + `"}}`,
			`{"mode":"run","bundle":{"url":"http://x"},"sha256":"` + sha + `"}`,
			`{"mode":"run","bundle":{"inline":"eA==","url":"https://x"},"sha256":"` + sha + `"}`,
		},
	}
	for name, list := range good {
		for _, in := range list {
			if err := Validate(name, []byte(in)); err != nil {
				t.Errorf("%s: %v", in, err)
			}
		}
	}
	for name, list := range bad {
		for _, in := range list {
			if Validate(name, []byte(in)) == nil {
				t.Errorf("%s accepted %s", name, in)
			}
		}
	}
}

func TestErrorsDoNotQuoteValues(t *testing.T) {
	for _, in := range []string{
		`{"action":"run_sql","with":{"dsn":"s3cret","query":"q","max_rows":"s3cret","driver":"s3cret"}}`,
		`{"action":"run_sql","with":{"dsn":["s3cret"],"query":"q"}}`,
		`{"action":"run_sql","with":{"dsn":"d","query":"q"},"extra":"s3cret"}`,
		`{"action":"s3cret","with":{"dsn":"d","query":"q"}}`,
		`{"action":"run_sql","with":{"dsn":"s3cret"`,
	} {
		err := Validate(ActionRunSQL, []byte(in))
		if err == nil || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v", in, err)
		}
	}
}
