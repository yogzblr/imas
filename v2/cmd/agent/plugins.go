package main

// Actions register themselves from their own packages.
import (
	_ "github.com/yogzblr/imas/v2/internal/actions/gossx"
	_ "github.com/yogzblr/imas/v2/internal/actions/httpx"
	_ "github.com/yogzblr/imas/v2/internal/actions/sqlx"
	_ "github.com/yogzblr/imas/v2/internal/appdeploy"
	_ "github.com/yogzblr/imas/v2/internal/appdeploy/kube"
	_ "github.com/yogzblr/imas/v2/internal/appdeploy/remote"
)
