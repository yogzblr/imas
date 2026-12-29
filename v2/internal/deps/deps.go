//go:build deps

// Package deps holds the third-party modules the build streams will need, so
// that go.mod pins them and their licences are scanned before any code uses
// them. Stream I removes it.
package deps

import (
	_ "filippo.io/age"
	_ "filippo.io/age/armor"
	_ "github.com/getsops/sops/v3/decrypt"
	_ "github.com/go-git/go-git/v5"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/goss-org/goss"
	_ "github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/masterzen/winrm"
	_ "github.com/microsoft/go-mssqldb"
	_ "github.com/nikolalohinski/gonja/v2"
	_ "github.com/pelletier/go-toml/v2"
	_ "github.com/pkg/sftp"
	_ "github.com/santhosh-tekuri/jsonschema/v6"
	_ "github.com/tidwall/gjson"
	_ "github.com/tidwall/sjson"
	_ "go.yaml.in/yaml/v3"
	_ "golang.org/x/crypto/ssh"
	_ "golang.org/x/crypto/ssh/knownhosts"
	_ "golang.org/x/sync/errgroup"
	_ "helm.sh/helm/v4/pkg/action"
	_ "helm.sh/helm/v4/pkg/chart/loader"
	_ "helm.sh/helm/v4/pkg/cli"
	_ "helm.sh/helm/v4/pkg/registry"
	_ "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	_ "k8s.io/client-go/dynamic"
	_ "k8s.io/client-go/kubernetes"
	_ "k8s.io/client-go/tools/clientcmd"
	_ "k8s.io/client-go/tools/portforward"
	_ "k8s.io/client-go/tools/remotecommand"
	_ "k8s.io/kubectl/pkg/drain"
	_ "oras.land/oras-go/v2/registry/remote"
)
